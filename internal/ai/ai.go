// Package ai adds an optional LLM-assisted triage layer. It sends FunnelRecon's
// STRUCTURED, already-redacted recon output to one or more hosted LLM providers
// (Gemini, Groq, Mistral, Cerebras, Together, OpenRouter, OpenAI, or a local
// Ollama) and returns prioritization + manual-testing guidance.
//
// Boundaries, by design:
//   - It never contacts scan targets and never drives the scanner.
//   - It only post-processes FunnelRecon output, which contains masked secret
//     previews — never raw credential values.
//   - It produces advice for a human to verify; it does not submit anything.
//
// Providers are tried in priority order with automatic failover, so a rate
// limit on a free tier falls through to the next configured key.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Message is one chat turn.
type Message struct {
	Role    string
	Content string
}

// Provider describes one LLM backend.
type Provider struct {
	Name    string // short id: groq, gemini, mistral...
	Kind    string // "openai" (OpenAI-compatible /chat/completions) or "gemini"
	BaseURL string
	Model   string
	EnvKey  string // environment variable holding the API key ("" = none, e.g. local)
	key     string
}

// registry holds defaults for every known provider. Models default to a free
// or low-cost tier; override with -ai-model or AI_MODEL.
var registry = []Provider{
	{Name: "groq", Kind: "openai", BaseURL: "https://api.groq.com/openai/v1", Model: "openai/gpt-oss-20b", EnvKey: "GROQ_API_KEY"},
	{Name: "gemini", Kind: "gemini", BaseURL: "https://generativelanguage.googleapis.com", Model: "gemini-3.8-flash", EnvKey: "GEMINI_API_KEY"},
	{Name: "mistral", Kind: "openai", BaseURL: "https://api.mistral.ai/v1", Model: "mistral-small-latest", EnvKey: "MISTRAL_API_KEY"},
	{Name: "cerebras", Kind: "openai", BaseURL: "https://api.cerebras.ai/v1", Model: "llama-3.3-70b", EnvKey: "CEREBRAS_API_KEY"},
	{Name: "together", Kind: "openai", BaseURL: "https://api.together.xyz/v1", Model: "meta-llama/Llama-3.3-70B-Instruct-Turbo-Free", EnvKey: "TOGETHER_API_KEY"},
	{Name: "openrouter", Kind: "openai", BaseURL: "https://openrouter.ai/api/v1", Model: "meta-llama/llama-3.3-70b-instruct:free", EnvKey: "OPENROUTER_API_KEY"},
	{Name: "openai", Kind: "openai", BaseURL: "https://api.openai.com/v1", Model: "gpt-4o-mini", EnvKey: "OPENAI_API_KEY"},
	{Name: "ollama", Kind: "openai", BaseURL: "http://localhost:11434/v1", Model: "llama3.1", EnvKey: ""},
}

// DefaultOrder is the failover priority (free/fast first).
var DefaultOrder = []string{"groq", "gemini", "mistral", "cerebras", "together", "openrouter", "openai", "ollama"}

// Known reports every provider id and the env var that enables it.
func Known() []Provider { return append([]Provider(nil), registry...) }

func lookup(name string) (Provider, bool) {
	for _, p := range registry {
		if p.Name == strings.ToLower(name) {
			return p, true
		}
	}
	return Provider{}, false
}

// Detect returns the enabled providers. only, when non-empty, restricts to that
// single provider id (and still requires its key, unless it is keyless like
// ollama). modelOverride replaces each provider's default model when set.
// enableOllama adds the local provider even though it has no key.
func Detect(only, modelOverride string, enableOllama bool) ([]Provider, error) {
	var order []string
	if only != "" && only != "auto" {
		if _, ok := lookup(only); !ok {
			return nil, fmt.Errorf("unknown -ai-provider %q (choices: %s)", only, strings.Join(DefaultOrder, ", "))
		}
		order = []string{strings.ToLower(only)}
	} else {
		order = DefaultOrder
	}
	var out []Provider
	for _, name := range order {
		p, _ := lookup(name)
		switch {
		case p.Name == "ollama":
			if enableOllama || only == "ollama" || os.Getenv("OLLAMA_HOST") != "" {
				if h := os.Getenv("OLLAMA_HOST"); h != "" {
					p.BaseURL = strings.TrimRight(h, "/") + "/v1"
				}
				out = append(out, apply(p, modelOverride))
			}
		case p.Name == "gemini":
			if k := firstEnv("GEMINI_API_KEY", "GOOGLE_API_KEY"); k != "" {
				p.key = k
				out = append(out, apply(p, modelOverride))
			}
		default:
			if k := os.Getenv(p.EnvKey); k != "" {
				p.key = k
				out = append(out, apply(p, modelOverride))
			}
		}
	}
	return out, nil
}

func apply(p Provider, model string) Provider {
	if model != "" {
		p.Model = model
	}
	return p
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

// Client runs chat completions across providers with failover.
type Client struct {
	Providers []Provider
	HTTP      *http.Client
	Timeout   time.Duration // per-provider request timeout
}

// New builds a client. A default HTTP client and timeout are used if unset.
func New(providers []Provider) *Client {
	return &Client{Providers: providers, HTTP: &http.Client{}, Timeout: 90 * time.Second}
}

// Result is one provider's answer.
type Result struct {
	Provider string
	Model    string
	Text     string
	Label    string // optional task tag, set in team mode
}

// Complete tries each provider in order and returns the first success.
func (c *Client) Complete(ctx context.Context, system, user string) (Result, error) {
	if len(c.Providers) == 0 {
		return Result{}, errors.New("no AI providers configured (set GROQ_API_KEY, GEMINI_API_KEY, MISTRAL_API_KEY, ... )")
	}
	return c.Chat(ctx, []Message{{Role: "system", Content: system}, {Role: "user", Content: user}})
}

// Chat runs a multi-turn conversation with failover across providers. messages
// is the full history (system first, then alternating user/assistant turns).
func (c *Client) Chat(ctx context.Context, messages []Message) (Result, error) {
	if len(c.Providers) == 0 {
		return Result{}, errors.New("no AI providers configured")
	}
	var errsList []string
	for _, p := range c.Providers {
		text, usedModel, err := c.call(ctx, p, messages)
		if err != nil {
			errsList = append(errsList, fmt.Sprintf("%s: %v", p.Name, err))
			continue
		}
		return Result{Provider: p.Name, Model: usedModel, Text: text}, nil
	}
	return Result{}, fmt.Errorf("all providers failed: %s", strings.Join(errsList, " | "))
}

// CompleteWith runs one specific provider (no failover).
func (c *Client) CompleteWith(ctx context.Context, p Provider, system, user string) (Result, error) {
	text, usedModel, err := c.call(ctx, p, []Message{{Role: "system", Content: system}, {Role: "user", Content: user}})
	if err != nil {
		return Result{}, err
	}
	return Result{Provider: p.Name, Model: usedModel, Text: text}, nil
}

// CompleteAll queries every provider CONCURRENTLY (not failover) and returns
// each result plus any per-provider warnings. Results keep provider order.
func (c *Client) CompleteAll(ctx context.Context, system, user string) ([]Result, []string) {
	jobs := make([]Job, len(c.Providers))
	for i, p := range c.Providers {
		jobs[i] = Job{Provider: p, System: system, User: user, Label: p.Name}
	}
	return c.RunJobs(ctx, jobs)
}

// Job is one provider+prompt unit of work for RunJobs.
type Job struct {
	Provider Provider
	System   string
	User     string
	Label    string // optional tag (e.g. the task name) surfaced on the Result
}

// RunJobs executes every job CONCURRENTLY and returns successful results
// (sorted by their original index) and warnings for the failures. This is how
// several models "multitask" at once, whether running the same task or
// different tasks split across providers.
func (c *Client) RunJobs(ctx context.Context, jobs []Job) ([]Result, []string) {
	type slot struct {
		idx int
		res Result
		err error
	}
	out := make([]slot, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func(i int, j Job) {
			defer wg.Done()
			text, usedModel, err := c.call(ctx, j.Provider, []Message{{Role: "system", Content: j.System}, {Role: "user", Content: j.User}})
			r := Result{Provider: j.Provider.Name, Model: usedModel, Text: text, Label: j.Label}
			out[i] = slot{idx: i, res: r, err: err}
		}(i, j)
	}
	wg.Wait()
	var results []Result
	var warnings []string
	sort.Slice(out, func(a, b int) bool { return out[a].idx < out[b].idx })
	for i, slt := range out {
		if slt.err != nil {
			lbl := jobs[i].Label
			if lbl == "" {
				lbl = jobs[i].Provider.Name
			}
			warnings = append(warnings, fmt.Sprintf("%s (%s): %v", lbl, jobs[i].Provider.Name, slt.err))
			continue
		}
		results = append(results, slt.res)
	}
	return results, warnings
}

// modelCache remembers a working model per provider so concurrent jobs and
// later runs in the same process skip re-discovery.
var modelCache sync.Map // key: provider name -> resolved model id

// call runs one completion, and if the configured model has been retired
// (a very common event — providers rotate models monthly), it discovers a
// current model from the provider's own list and retries once. It returns the
// response text and the model that actually produced it.
func (c *Client) call(ctx context.Context, p Provider, msgs []Message) (string, string, error) {
	if cached, ok := modelCache.Load(p.Name); ok {
		if m, _ := cached.(string); m != "" {
			p.Model = m
		}
	}
	text, err := c.once(ctx, p, msgs)
	if err == nil {
		return text, p.Model, nil
	}
	if !looksLikeModelError(err) {
		return "", p.Model, err
	}
	alt := c.discoverModel(ctx, p)
	if alt == "" || alt == p.Model {
		return "", p.Model, err // keep the original, informative error
	}
	p.Model = alt
	text, retryErr := c.once(ctx, p, msgs)
	if retryErr != nil {
		return "", p.Model, retryErr
	}
	modelCache.Store(p.Name, alt)
	return text, alt, nil
}

func (c *Client) once(ctx context.Context, p Provider, msgs []Message) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	var req *http.Request
	var err error
	if p.Kind == "gemini" {
		req, err = geminiRequest(ctx, p, msgs)
	} else {
		req, err = openAIRequest(ctx, p, msgs)
	}
	if err != nil {
		return "", err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, snippet(body))
	}
	if p.Kind == "gemini" {
		return parseGemini(body)
	}
	return parseOpenAI(body)
}

// looksLikeModelError reports whether err is about a missing/retired/forbidden
// model (so retrying with another model may help) rather than auth or network.
func looksLikeModelError(err error) bool {
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "http 404") || strings.Contains(s, "http 403") || strings.Contains(s, "http 400") {
		for _, k := range []string{"model", "tier", "does not exist", "not available", "no longer", "decommission", "deprecat", "access"} {
			if strings.Contains(s, k) {
				return true
			}
		}
	}
	return false
}

// discoverModel asks the provider which models it currently serves and picks a
// reasonable chat model. Returns "" if it cannot find one.
func (c *Client) discoverModel(ctx context.Context, p Provider) string {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if p.Kind == "gemini" {
		return c.discoverGemini(ctx, p)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.BaseURL, "/")+"/models", nil)
	if err != nil {
		return ""
	}
	if p.key != "" {
		req.Header.Set("Authorization", "Bearer "+p.key)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var r struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &r) != nil {
		return ""
	}
	ids := make([]string, 0, len(r.Data))
	for _, d := range r.Data {
		ids = append(ids, d.ID)
	}
	return pickChatModel(ids)
}

func (c *Client) discoverGemini(ctx context.Context, p Provider) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.BaseURL, "/")+"/v1beta/models", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("x-goog-api-key", p.key)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ""
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var r struct {
		Models []struct {
			Name    string   `json:"name"`
			Methods []string `json:"supportedGenerationMethods"`
		} `json:"models"`
	}
	if json.Unmarshal(body, &r) != nil {
		return ""
	}
	var flash, any string
	for _, m := range r.Models {
		ok := false
		for _, meth := range m.Methods {
			if meth == "generateContent" {
				ok = true
			}
		}
		if !ok {
			continue
		}
		id := strings.TrimPrefix(m.Name, "models/")
		if !strings.Contains(id, "gemini") {
			continue
		}
		if any == "" {
			any = id
		}
		if flash == "" && strings.Contains(id, "flash") && !strings.Contains(id, "lite") && !strings.Contains(id, "thinking") {
			flash = id
		}
	}
	if flash != "" {
		return flash
	}
	return any
}

// pickChatModel chooses a general chat model id from a provider's list,
// skipping audio/vision/embedding/safety/specialty models.
func pickChatModel(ids []string) string {
	skip := []string{"whisper", "embed", "guard", "tts", "stt", "moderation", "rerank", "ocr", "vision", "-vl", "audio", "image", "voxtral", "pixtral", "mamba", "codestral", "distil", "saba"}
	prefer := []string{"gpt-oss-20b", "gpt-oss", "instant", "small", "mini", "nemo", "llama", "qwen", "gemma", "mixtral", "instruct"}
	var candidates []string
	for _, id := range ids {
		low := strings.ToLower(id)
		bad := false
		for _, s := range skip {
			if strings.Contains(low, s) {
				bad = true
				break
			}
		}
		if !bad {
			candidates = append(candidates, id)
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	for _, pref := range prefer {
		for _, id := range candidates {
			if strings.Contains(strings.ToLower(id), pref) {
				return id
			}
		}
	}
	sort.Strings(candidates)
	return candidates[0]
}

func openAIRequest(ctx context.Context, p Provider, msgs []Message) (*http.Request, error) {
	mm := make([]map[string]string, 0, len(msgs))
	for _, m := range msgs {
		mm = append(mm, map[string]string{"role": m.Role, "content": m.Content})
	}
	payload := map[string]any{
		"model":       p.Model,
		"temperature": 0.2,
		"stream":      false,
		"messages":    mm,
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(p.BaseURL, "/")+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.key != "" {
		req.Header.Set("Authorization", "Bearer "+p.key)
	}
	if p.Name == "openrouter" {
		req.Header.Set("HTTP-Referer", "https://github.com/sydneyspider/Funnel-Recon")
		req.Header.Set("X-Title", "FunnelRecon")
	}
	return req, nil
}

func geminiRequest(ctx context.Context, p Provider, msgs []Message) (*http.Request, error) {
	var systemParts []map[string]string
	var contents []map[string]any
	for _, m := range msgs {
		switch m.Role {
		case "system":
			systemParts = append(systemParts, map[string]string{"text": m.Content})
		case "assistant":
			contents = append(contents, map[string]any{"role": "model", "parts": []map[string]string{{"text": m.Content}}})
		default:
			contents = append(contents, map[string]any{"role": "user", "parts": []map[string]string{{"text": m.Content}}})
		}
	}
	payload := map[string]any{
		"contents":         contents,
		"generationConfig": map[string]any{"temperature": 0.2, "maxOutputTokens": 2048},
	}
	if len(systemParts) > 0 {
		payload["systemInstruction"] = map[string]any{"parts": systemParts}
	}
	b, _ := json.Marshal(payload)
	url := fmt.Sprintf("%s/v1beta/models/%s:generateContent", strings.TrimRight(p.BaseURL, "/"), p.Model)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// Key travels in a header, not the query string, so it stays out of logs.
	req.Header.Set("x-goog-api-key", p.key)
	return req, nil
}

func parseOpenAI(body []byte) (string, error) {
	var r struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", fmt.Errorf("decode: %w", err)
	}
	if r.Error != nil {
		return "", errors.New(r.Error.Message)
	}
	if len(r.Choices) == 0 || strings.TrimSpace(r.Choices[0].Message.Content) == "" {
		return "", errors.New("empty completion")
	}
	return strings.TrimSpace(r.Choices[0].Message.Content), nil
}

func parseGemini(body []byte) (string, error) {
	var r struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", fmt.Errorf("decode: %w", err)
	}
	if r.Error != nil {
		return "", errors.New(r.Error.Message)
	}
	var b strings.Builder
	if len(r.Candidates) > 0 {
		for _, part := range r.Candidates[0].Content.Parts {
			b.WriteString(part.Text)
		}
	}
	if strings.TrimSpace(b.String()) == "" {
		return "", errors.New("empty completion")
	}
	return strings.TrimSpace(b.String()), nil
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

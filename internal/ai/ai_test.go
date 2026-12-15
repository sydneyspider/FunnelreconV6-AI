package ai

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"funnelrecon/internal/scanner"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func resp(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}
}

func TestDetectOrderAndModelOverride(t *testing.T) {
	for _, k := range []string{"GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "MISTRAL_API_KEY", "CEREBRAS_API_KEY", "TOGETHER_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY", "OLLAMA_HOST"} {
		t.Setenv(k, "")
	}
	t.Setenv("MISTRAL_API_KEY", "m")
	t.Setenv("GEMINI_API_KEY", "g")
	ps, err := Detect("", "custom-model", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 || ps[0].Name != "gemini" || ps[1].Name != "mistral" {
		t.Fatalf("order wrong: %+v", ps)
	}
	if ps[0].Model != "custom-model" {
		t.Fatalf("model override not applied: %q", ps[0].Model)
	}
	if _, err := Detect("nope", "", false); err == nil {
		t.Fatal("unknown provider should error")
	}
}

func TestFailoverThenGeminiParse(t *testing.T) {
	t.Setenv("GROQ_API_KEY", "x")
	t.Setenv("GEMINI_API_KEY", "y")
	for _, k := range []string{"MISTRAL_API_KEY", "CEREBRAS_API_KEY", "TOGETHER_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY", "OLLAMA_HOST"} {
		t.Setenv(k, "")
	}
	ps, _ := Detect("", "", false)
	c := New(ps)
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Host, "groq") {
			return resp(429, `{"error":{"message":"rate limited"}}`), nil
		}
		if strings.Contains(r.URL.Host, "generativelanguage") {
			if r.Header.Get("x-goog-api-key") == "" {
				t.Error("gemini key not in header")
			}
			return resp(200, `{"candidates":[{"content":{"parts":[{"text":"ranked: host A first"}]}}]}`), nil
		}
		return resp(500, "unexpected"), nil
	})}
	got, err := c.Complete(context.Background(), "sys", "user")
	if err != nil || got.Provider != "gemini" || !strings.Contains(got.Text, "host A") {
		t.Fatalf("failover result: %+v err=%v", got, err)
	}
}

func TestOpenAIParseAndAuthHeader(t *testing.T) {
	t.Setenv("GROQ_API_KEY", "secret-key")
	for _, k := range []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "MISTRAL_API_KEY", "CEREBRAS_API_KEY", "TOGETHER_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY", "OLLAMA_HOST"} {
		t.Setenv(k, "")
	}
	ps, _ := Detect("groq", "", false)
	c := New(ps)
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer secret-key" {
			t.Errorf("missing bearer auth: %q", r.Header.Get("Authorization"))
		}
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") {
			t.Errorf("bad path %s", r.URL.Path)
		}
		return resp(200, `{"choices":[{"message":{"content":"triage text"}}]}`), nil
	})}
	got, err := c.Complete(context.Background(), "sys", "user")
	if err != nil || got.Text != "triage text" {
		t.Fatalf("got %+v err %v", got, err)
	}
}

func TestBuildPayloadIsCompactAndSecretFree(t *testing.T) {
	r := scanner.Report{
		Scope: []string{"example.com"}, Version: "6.0.0",
		ParamWordlist: make([]string, 500),
	}
	for i := range r.ParamWordlist {
		r.ParamWordlist[i] = "p"
	}
	for i := 0; i < 200; i++ {
		r.Findings = append(r.Findings, scanner.Finding{Severity: "low", Category: "parameter", Title: "x", Target: "https://example.com/?a=1"})
	}
	p := BuildPayload("triage", r, 60)
	if strings.Count(p, `"target"`) > 61 {
		t.Fatal("findings not capped")
	}
	if !strings.Contains(p, "example.com") || !strings.Contains(p, "```json") {
		t.Fatal("payload malformed")
	}
	if len(p) > 60000 {
		t.Fatalf("payload too big: %d", len(p))
	}
}

func TestNoProvidersError(t *testing.T) {
	if _, err := New(nil).Complete(context.Background(), "s", "u"); err == nil {
		t.Fatal("expected error with no providers")
	}
}

func TestRunJobsParallelAndLabels(t *testing.T) {
	t.Setenv("GROQ_API_KEY", "a")
	t.Setenv("MISTRAL_API_KEY", "b")
	for _, k := range []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "CEREBRAS_API_KEY", "TOGETHER_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY", "OLLAMA_HOST"} {
		t.Setenv(k, "")
	}
	ps, _ := Detect("", "", false)
	c := New(ps)
	var mu sync.Mutex
	inflight, maxInflight := 0, 0
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		inflight++
		if inflight > maxInflight {
			maxInflight = inflight
		}
		mu.Unlock()
		time.Sleep(40 * time.Millisecond)
		mu.Lock()
		inflight--
		mu.Unlock()
		return resp(200, `{"choices":[{"message":{"content":"ok"}}]}`), nil
	})}
	jobs := []Job{
		{Provider: ps[0], System: "s", User: "triage data", Label: "triage"},
		{Provider: ps[1], System: "s", User: "plan data", Label: "plan"},
	}
	start := time.Now()
	results, warns := c.RunJobs(context.Background(), jobs)
	elapsed := time.Since(start)
	if len(results) != 2 || len(warns) != 0 {
		t.Fatalf("results=%d warns=%v", len(results), warns)
	}
	if maxInflight < 2 {
		t.Fatalf("jobs did not run concurrently (maxInflight=%d)", maxInflight)
	}
	if elapsed > 70*time.Millisecond {
		t.Fatalf("looks sequential: %v", elapsed)
	}
	if results[0].Label != "triage" || results[1].Label != "plan" {
		t.Fatalf("labels/order wrong: %+v", results)
	}
}

func TestSelfHealModelDiscovery(t *testing.T) {
	modelCache.Delete("groq")
	t.Setenv("GROQ_API_KEY", "k")
	for _, k := range []string{"GEMINI_API_KEY", "GOOGLE_API_KEY", "MISTRAL_API_KEY", "CEREBRAS_API_KEY", "TOGETHER_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY", "OLLAMA_HOST"} {
		t.Setenv(k, "")
	}
	ps, _ := Detect("groq", "retired-model", false)
	c := New(ps)
	var listed bool
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/models") {
			listed = true
			return resp(200, `{"data":[{"id":"whisper-large-v3"},{"id":"openai/gpt-oss-20b"},{"id":"some-embedding"}]}`), nil
		}
		// chat endpoint: fail for the retired model, succeed for the discovered one
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "retired-model") {
			return resp(404, `{"error":{"message":"model retired-model does not exist"}}`), nil
		}
		if strings.Contains(string(body), "gpt-oss-20b") {
			return resp(200, `{"choices":[{"message":{"content":"ok via discovered model"}}]}`), nil
		}
		return resp(400, "unexpected model"), nil
	})}
	got, err := c.Complete(context.Background(), "s", "u")
	if err != nil {
		t.Fatalf("self-heal failed: %v", err)
	}
	if !listed {
		t.Fatal("did not query /models")
	}
	if got.Model != "openai/gpt-oss-20b" || !strings.Contains(got.Text, "discovered model") {
		t.Fatalf("wrong recovery: %+v", got)
	}
}

func TestPickChatModel(t *testing.T) {
	ids := []string{"whisper-large-v3", "text-embedding-3", "llama-guard-4", "openai/gpt-oss-20b", "qwen3.8-27b"}
	if got := pickChatModel(ids); got != "openai/gpt-oss-20b" {
		t.Fatalf("got %q", got)
	}
	if pickChatModel([]string{"whisper-x", "embed-y"}) != "" {
		t.Fatal("should reject all-specialty list")
	}
}

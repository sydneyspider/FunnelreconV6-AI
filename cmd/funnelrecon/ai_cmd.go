// CLI glue for the optional AI triage step. Runs after the scan, operates only
// on the finished (secret-free) report, writes ai-triage.md and prints a note.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"funnelrecon/internal/ai"
	reportpkg "funnelrecon/internal/report"
	"funnelrecon/internal/scanner"
	"github.com/pterm/pterm"
)

type aiOptions struct {
	provider, model, task, outDir string
	all, local, silent            bool
}

// runAICheck pings each configured provider with a trivial prompt so the user
// can confirm their keys work and see which model is actually served.
func runAICheck(ctx context.Context, o aiOptions) {
	providers, err := ai.Detect(o.provider, o.model, o.local)
	if err != nil {
		pterm.Error.Println(err)
		return
	}
	if len(providers) == 0 {
		pterm.Warning.Println("AI: no provider API key found. Set GROQ_API_KEY, GEMINI_API_KEY, MISTRAL_API_KEY, ... (or -ai-local for Ollama).")
		return
	}
	client := ai.New(providers)
	client.Timeout = 30 * time.Second
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	pterm.Info.Printf("Checking %d provider(s)...\n", len(providers))
	ok := 0
	for _, p := range providers {
		res, err := client.CompleteWith(ctx, p, "You are a connectivity test.", "Reply with exactly: OK")
		if err != nil {
			pterm.Println(pterm.FgLightRed.Sprint("  ✗ "+p.Name) + " — " + trimErr(err.Error()))
			continue
		}
		ok++
		reply := strings.TrimSpace(res.Text)
		if len(reply) > 40 {
			reply = reply[:40] + "…"
		}
		pterm.Println(pterm.FgLightGreen.Sprint("  ✓ "+res.Provider) + " [" + res.Model + "] → " + reply)
	}
	pterm.Info.Printf("%d/%d providers working.\n", ok, len(providers))
}

func trimErr(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func runAITriage(ctx context.Context, report scanner.Report, o aiOptions) {
	providers, err := ai.Detect(o.provider, o.model, o.local)
	if err != nil {
		pterm.Warning.Printf("AI: %v\n", err)
		return
	}
	if len(providers) == 0 {
		pterm.Warning.Println("AI: no provider API key found. Set one of GROQ_API_KEY, GEMINI_API_KEY, MISTRAL_API_KEY, CEREBRAS_API_KEY, TOGETHER_API_KEY, OPENROUTER_API_KEY, OPENAI_API_KEY (or -ai-local with Ollama).")
		return
	}
	names := make([]string, len(providers))
	for i, p := range providers {
		names[i] = p.Name
	}
	infof("AI: triaging with %s (%s)\n", strings.Join(names, ", "), o.task)

	client := ai.New(providers)
	client.Timeout = 90 * time.Second

	aiCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()

	var results []ai.Result
	var warnings []string
	switch {
	case strings.EqualFold(o.task, "all"):
		// Team mode: split the three tasks across the available providers and
		// run them all at once. With one provider it does all three in parallel.
		tasks := ai.AllTasks()
		jobs := make([]ai.Job, len(tasks))
		for i, tk := range tasks {
			jobs[i] = ai.Job{
				Provider: providers[i%len(providers)],
				System:   ai.SystemPrompt,
				User:     ai.BuildPayload(tk, report, 60),
				Label:    tk,
			}
		}
		results, warnings = client.RunJobs(aiCtx, jobs)
		if len(results) == 0 {
			pterm.Warning.Printf("AI: every task failed: %s\n", strings.Join(warnings, " | "))
			return
		}
	case o.all:
		// Every provider runs the same task, concurrently (second opinions).
		results, warnings = client.CompleteAll(aiCtx, ai.SystemPrompt, ai.BuildPayload(o.task, report, 60))
		if len(results) == 0 {
			pterm.Warning.Printf("AI: every provider failed: %s\n", strings.Join(warnings, " | "))
			return
		}
	default:
		res, err := client.Complete(aiCtx, ai.SystemPrompt, ai.BuildPayload(o.task, report, 60))
		if err != nil {
			pterm.Warning.Printf("AI: %v\n", err)
			return
		}
		results = []ai.Result{res}
	}

	md := ai.RenderMarkdown(o.task, results, warnings)
	if o.outDir != "" {
		path := filepath.Join(o.outDir, "ai-triage.md")
		if err := reportpkg.WriteFile(path, []byte(md)); err != nil {
			pterm.Warning.Printf("AI: could not write %s: %v\n", path, err)
		} else {
			infof("AI: wrote %s (model: %s)\n", path, results[0].Provider)
		}
	}
	if o.silent {
		return
	}
	pterm.Println(pterm.FgLightCyan.Sprint("\n──────── AI triage ────────"))
	fmt.Fprintln(os.Stdout, md)
}

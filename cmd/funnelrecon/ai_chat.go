// Interactive AI chat in the terminal (-ai-chat). Talks to the configured
// providers with failover and keeps conversation history. Optionally loads a
// prior scan's report as context so you can ask about real findings. Same
// safety stance as triage: analysis and manual guidance only.
package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"funnelrecon/internal/ai"
	"github.com/pterm/pterm"
)

const chatSystemPrompt = `You are a bug bounty / security recon assistant chatting with an authorized researcher in their terminal.
Help them reason about reconnaissance results and plan MANUAL testing.
Rules: treat any findings as UNVERIFIED leads; suggest manual verification within program rules; do NOT provide mass-exploitation payloads or automated attack scripts; never invent results; flag anything out-of-scope; remind them to verify before reporting. Keep answers focused and practical. Plain text / light Markdown.`

func runAIChat(ctx context.Context, o aiOptions, contextFile string) {
	providers, err := ai.Detect(o.provider, o.model, o.local)
	if err != nil {
		pterm.Error.Println(err)
		return
	}
	if len(providers) == 0 {
		pterm.Warning.Println("AI chat: no provider API key found. Set GROQ_API_KEY / GEMINI_API_KEY / OPENROUTER_API_KEY, or -ai-local for Ollama.")
		return
	}
	client := ai.New(providers)
	client.Timeout = 90 * time.Second

	history := []ai.Message{{Role: "system", Content: chatSystemPrompt}}
	if contextFile != "" {
		data, err := os.ReadFile(contextFile)
		if err != nil {
			pterm.Warning.Printf("AI chat: could not read context %s: %v\n", contextFile, err)
		} else {
			if len(data) > 48000 {
				data = data[:48000]
			}
			history = append(history, ai.Message{Role: "user", Content: "Here is reconnaissance data for reference in this conversation (unverified leads):\n" + string(data)})
			history = append(history, ai.Message{Role: "assistant", Content: "Loaded the recon data. Ask me anything about it — I'll help you prioritize and plan manual checks."})
			pterm.Success.Printf("Loaded context from %s (%d bytes)\n", contextFile, len(data))
		}
	}

	names := make([]string, len(providers))
	for i, p := range providers {
		names[i] = p.Name
	}
	pterm.Println(pterm.FgLightCyan.Sprint("FunnelRecon AI chat") + pterm.FgGray.Sprint("  providers: "+strings.Join(names, ", ")))
	pterm.Println(pterm.FgGray.Sprint("Type your question. Commands: /reset  /exit  /help"))
	pterm.Println()

	reader := bufio.NewReader(os.Stdin)
	for {
		if ctx.Err() != nil {
			return
		}
		fmt.Print(pterm.FgLightGreen.Sprint("you> "))
		line, err := reader.ReadString('\n')
		if err != nil { // EOF / Ctrl-D
			pterm.Println()
			return
		}
		msg := strings.TrimSpace(line)
		switch strings.ToLower(msg) {
		case "":
			continue
		case "/exit", "/quit", "/q":
			return
		case "/help":
			pterm.Println(pterm.FgGray.Sprint("Ask about your recon findings or bug-bounty methodology. /reset clears history (keeps loaded context). /exit quits."))
			continue
		case "/reset":
			kept := history[:1]
			if len(history) > 1 && history[1].Role == "user" {
				kept = history[:3] // keep system + loaded context exchange
			}
			history = append([]ai.Message{}, kept...)
			pterm.Println(pterm.FgGray.Sprint("(history reset)"))
			continue
		}

		history = append(history, ai.Message{Role: "user", Content: msg})
		turnCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		res, err := client.Chat(turnCtx, trimHistory(history))
		cancel()
		if err != nil {
			pterm.Warning.Printf("AI: %v\n", err)
			history = history[:len(history)-1] // drop the unanswered turn
			continue
		}
		pterm.Println(pterm.FgLightCyan.Sprint(res.Provider+"> ") + res.Text)
		pterm.Println()
		history = append(history, ai.Message{Role: "assistant", Content: res.Text})
	}
}

// trimHistory keeps the system turn, the loaded-context exchange, and the most
// recent turns so the prompt stays within free-tier context limits.
func trimHistory(h []ai.Message) []ai.Message {
	const maxTurns = 16
	if len(h) <= maxTurns+3 {
		return h
	}
	head := h[:1]
	if len(h) > 2 && h[1].Role == "user" && h[2].Role == "assistant" {
		head = h[:3] // preserve loaded context
	}
	tail := h[len(h)-maxTurns:]
	return append(append([]ai.Message{}, head...), tail...)
}

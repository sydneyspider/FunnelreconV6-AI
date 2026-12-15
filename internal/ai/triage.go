// Triage prompt construction. The payload sent to the model is a compact,
// secret-free summary of a scanner.Report: findings, host scores, tech and
// intel counts. Raw endpoint dumps and anything bulky are trimmed.
package ai

import (
	"encoding/json"
	"fmt"
	"strings"

	"funnelrecon/internal/scanner"
)

// SystemPrompt fixes the assistant's role and the safety boundaries. It is sent
// as the system turn on every task.
const SystemPrompt = `You are a senior bug bounty triage assistant working for an authorized security researcher.
You receive STRUCTURED, UNVERIFIED reconnaissance output from the FunnelRecon tool for a target the user is authorized to test.

Your job is to help the researcher PRIORITIZE and MANUALLY VERIFY — not to attack.

Hard rules:
1. Everything in the input is an UNVERIFIED lead. Never state that a vulnerability is confirmed. Use words like "candidate", "worth checking", "possible".
2. Suggest MANUAL verification steps a human performs within the program's rules (e.g. what to look at in Burp, which request to try once). Do NOT provide mass-exploitation payloads, automated attack scripts, or ready-to-fire exploit chains.
3. Never invent findings that are not supported by the provided data.
4. Respect scope. If something looks out-of-scope, third-party, or like it belongs to another company, say so and advise confirming scope before touching it.
5. Remind the researcher that many programs reject automated/AI-only reports, so they must reproduce and write up findings themselves.
6. Be concise. Output Markdown.`

// reduced is the trimmed, secret-free view of a report that the model sees.
type reduced struct {
	Scope       []string            `json:"scope"`
	OutOfScope  []string            `json:"out_of_scope,omitempty"`
	Stats       scanner.Statistics  `json:"stats"`
	TopFindings []scanner.Finding   `json:"top_findings"`
	HostScores  []scanner.HostScore `json:"host_scores,omitempty"`
	HighValue   []string            `json:"high_value_surfaces,omitempty"`
	Exposures   []string            `json:"exposure_leads,omitempty"`
	JSHosts     []string            `json:"js_only_hosts,omitempty"`
	CloudRefs   []string            `json:"cloud_storage_refs,omitempty"`
	SourceMaps  []string            `json:"exposed_source_maps,omitempty"`
	ParamSample []string            `json:"sample_params,omitempty"`
}

// BuildPayload returns the user-turn text: a short instruction plus compact JSON.
// maxFindings caps how many prioritized leads are included.
func BuildPayload(task string, r scanner.Report, maxFindings int) string {
	if maxFindings <= 0 {
		maxFindings = 60
	}
	red := reduced{
		Scope: r.Scope, OutOfScope: r.OutOfScope, Stats: r.Statistics,
		HostScores: capScores(r.HostScores, 20),
		JSHosts:    capStr(r.JSIntel.Hosts, 40), CloudRefs: capStr(r.JSIntel.CloudRefs, 40),
		ParamSample: capStr(r.ParamWordlist, 60),
	}
	for i, f := range r.Findings {
		if i >= maxFindings {
			break
		}
		red.TopFindings = append(red.TopFindings, f)
	}
	for _, p := range r.Profiles {
		red.HighValue = append(red.HighValue, p.HighValue...)
	}
	red.HighValue = dedup(red.HighValue)
	for _, e := range r.Exposures {
		red.Exposures = append(red.Exposures, e.Severity+" "+e.Title+" "+e.URL)
	}
	for _, m := range r.SourceMaps {
		red.SourceMaps = append(red.SourceMaps, m.URL)
	}
	blob, _ := json.MarshalIndent(red, "", " ")
	if len(blob) > 48000 { // keep well within free-tier context limits
		blob = blob[:48000]
	}
	return taskInstruction(task) + "\n\nFunnelRecon data (JSON):\n```json\n" + string(blob) + "\n```"
}

func taskInstruction(task string) string {
	switch strings.ToLower(task) {
	case "plan":
		return `Produce a focused MANUAL testing plan. Group the leads by likely issue type (access control, injection points, exposed info, auth, CORS, takeover...). For each group give: which hosts/URLs to look at first, what a human should check (not payloads), and how to confirm scope. Rank groups by potential impact. End with the 5 leads you would test first and why.`
	case "report":
		return `For the single most promising lead, draft a responsible-disclosure report SKELETON: Title, Summary, Affected asset, Steps to reproduce (as a numbered checklist the researcher will fill in after manual verification — do not fabricate results), Impact, Suggested remediation. Add a note that the researcher must verify before submitting.`
	default: // triage
		return `Triage these recon leads. Give: (1) a 2-3 sentence overview of the attack surface, (2) a ranked shortlist of the most promising leads with ONE line each on why and what to check manually, (3) any items that look out-of-scope or third-party, (4) a short "do this next" list. Keep it tight.`
	}
}

func capScores(s []scanner.HostScore, n int) []scanner.HostScore {
	if len(s) > n {
		return s[:n]
	}
	return s
}
func capStr(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// AllTasks is the ordered set run by team mode (-ai-task all).
func AllTasks() []string { return []string{"triage", "plan", "report"} }

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// RenderMarkdown wraps one or more model results into a single document. When a
// result carries a Label (team mode), it heads that section.
func RenderMarkdown(task string, results []Result, warnings []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# FunnelRecon AI triage (%s)\n\n", task)
	b.WriteString("> AI-generated analysis of **unverified** recon leads. Verify every item manually and within the program's rules before acting or reporting. Many programs reject AI-only or automated reports.\n\n")
	for i, r := range results {
		heading := r.Provider + " (" + r.Model + ")"
		if r.Label != "" {
			heading = capitalize(r.Label) + " — " + heading
		}
		if len(results) > 1 {
			fmt.Fprintf(&b, "## %s\n\n", heading)
		} else {
			fmt.Fprintf(&b, "_model: %s_\n\n", heading)
		}
		b.WriteString(r.Text)
		b.WriteString("\n\n")
		if i < len(results)-1 {
			b.WriteString("---\n\n")
		}
	}
	if len(warnings) > 0 {
		b.WriteString("---\n\n### Provider notes\n\n")
		for _, w := range warnings {
			fmt.Fprintf(&b, "- %s\n", w)
		}
	}
	return b.String()
}

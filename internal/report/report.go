// Package report renders a scanner.Report as Markdown, a self-contained
// HTML dashboard, and an "artifact directory" of plain-text lists designed
// to chain into other tools (httpx, nuclei, ffuf, arjun, katana...).
// Outputs never contain secret values (the scanner never keeps them) but do
// contain target metadata: they are written with 0600 permissions.
package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"funnelrecon/internal/scanner"
)

// Counts tallies prioritized findings by severity.
func Counts(r scanner.Report) map[string]int {
	c := map[string]int{}
	for _, f := range r.Findings {
		c[f.Severity]++
	}
	return c
}

// Markdown renders a triage-oriented summary suitable for notes or a draft.
func Markdown(r scanner.Report) string {
	var b strings.Builder
	c := Counts(r)
	fmt.Fprintf(&b, "# FunnelRecon %s report\n\n", r.Version)
	fmt.Fprintf(&b, "- **Scanned:** %s\n- **Scope:** %s\n", r.ScannedAt.Format("2006-01-02 15:04 MST"), strings.Join(r.Scope, ", "))
	if len(r.OutOfScope) > 0 {
		fmt.Fprintf(&b, "- **Out of scope (excluded):** %s\n", strings.Join(r.OutOfScope, ", "))
	}
	s := r.Statistics
	fmt.Fprintf(&b, "- **Hosts:** %d discovered, %d live | **Endpoints:** %d | **JS:** %d | **Params:** %d\n", s.DiscoveredHosts, s.LiveHosts, s.URLs, s.JSFiles, s.Params)
	fmt.Fprintf(&b, "- **Leads:** critical %d · high %d · medium %d · low %d · info %d\n\n", c["critical"], c["high"], c["medium"], c["low"], c["info"])
	b.WriteString("> Every item below is an **unverified lead**. Confirm manually, stay within program rules, and never use discovered credentials.\n\n")
	if len(r.NewHosts)+len(r.NewFindings) > 0 {
		fmt.Fprintf(&b, "## What's new since last run\n\n- New hosts: %d\n- New findings: %d\n\n", len(r.NewHosts), len(r.NewFindings))
		for _, h := range r.NewHosts {
			fmt.Fprintf(&b, "  - `%s`\n", h)
		}
		b.WriteString("\n")
	}
	b.WriteString("## Prioritized leads\n\n")
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		var rows []scanner.Finding
		for _, f := range r.Findings {
			if f.Severity == sev {
				rows = append(rows, f)
			}
		}
		if len(rows) == 0 {
			continue
		}
		fmt.Fprintf(&b, "### %s (%d)\n\n", strings.ToUpper(sev), len(rows))
		for i, f := range rows {
			if i >= 200 {
				fmt.Fprintf(&b, "- …%d more in JSON\n", len(rows)-200)
				break
			}
			newTag := ""
			if f.New {
				newTag = " 🆕"
			}
			fmt.Fprintf(&b, "- **[%s] %s**%s — `%s`\n", f.Category, f.Title, newTag, f.Target)
			if f.Detail != "" {
				fmt.Fprintf(&b, "  - %s\n", f.Detail)
			}
			if f.Next != "" {
				fmt.Fprintf(&b, "  - _Next:_ %s\n", f.Next)
			}
		}
		b.WriteString("\n")
	}
	if len(r.HostScores) > 0 {
		b.WriteString("## Attack surface ranking\n\n| Score | Host | Status | Title | Tech |\n|---:|---|---:|---|---|\n")
		for i, h := range r.HostScores {
			if i >= 50 {
				break
			}
			fmt.Fprintf(&b, "| %d | `%s` | %d | %s | %s |\n", h.Score, h.Host, h.Status, mdEscape(h.Title), mdEscape(strings.Join(h.Tech, ", ")))
		}
		b.WriteString("\n")
	}
	if len(r.Profiles) > 0 {
		b.WriteString("## Favicon pivots (Shodan)\n\n")
		n := 0
		for _, p := range r.Profiles {
			if p.ShodanQuery != "" {
				fmt.Fprintf(&b, "- `%s` → `%s`\n", p.Host, p.ShodanQuery)
				n++
			}
		}
		if n == 0 {
			b.WriteString("_Run with `-favicon` (or `-profile deep`) to compute favicon hashes._\n")
		}
		b.WriteString("\n")
	}
	ji := r.JSIntel
	if len(ji.Hosts)+len(ji.GraphQLOps) > 0 {
		b.WriteString("## JavaScript intelligence\n\n")
		list(&b, "In-scope hosts referenced in JS (not in enumeration)", ji.Hosts)
		list(&b, "GraphQL operations", ji.GraphQLOps)
	}
	if len(r.Warnings) > 0 {
		fmt.Fprintf(&b, "## Coverage warnings (%d)\n\n", len(r.Warnings))
		for i, w := range r.Warnings {
			if i >= 30 {
				fmt.Fprintf(&b, "- …%d more in JSON\n", len(r.Warnings)-30)
				break
			}
			fmt.Fprintf(&b, "- %s\n", w)
		}
	}
	return b.String()
}

func list(b *strings.Builder, title string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "**%s** (%d)\n\n", title, len(items))
	for i, it := range items {
		if i >= 50 {
			fmt.Fprintf(b, "- …%d more\n", len(items)-50)
			break
		}
		fmt.Fprintf(b, "- `%s`\n", it)
	}
	b.WriteString("\n")
}

func mdEscape(s string) string { return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s) }

// WriteFile writes data with 0600 permissions.
func WriteFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Artifacts writes the full output set into dir (created 0700).
func Artifacts(dir string, r scanner.Report) ([]string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	var written []string
	put := func(name string, lines []string) error {
		if len(lines) == 0 {
			return nil
		}
		p := filepath.Join(dir, name)
		written = append(written, p)
		return WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"))
	}
	var live, nuclei, candidates, apis, hv, favicons []string
	for _, p := range r.Profiles {
		live = append(live, p.URL)
		nuclei = append(nuclei, strings.TrimSuffix(p.URL, "/"))
		if len(p.HighValue) > 0 {
			hv = append(hv, p.URL+"  # "+strings.Join(p.HighValue, ", "))
		}
		if p.ShodanQuery != "" {
			favicons = append(favicons, p.Host+"\t"+p.ShodanQuery)
		}
	}
	for _, c := range r.Candidates {
		if c.Risk == "API DISCOVERY" {
			apis = append(apis, c.URL)
		} else if c.Method == "" {
			candidates = append(candidates, c.URL)
		}
	}
	var sm []string
	for _, m := range r.SourceMaps {
		sm = append(sm, m.URL)
	}
	sort.Strings(live)
	steps := []struct {
		name  string
		lines []string
	}{
		{"subdomains.txt", r.Hosts}, {"new-subdomains.txt", r.NewHosts}, {"live-urls.txt", live},
		{"nuclei-targets.txt", nuclei}, {"endpoints.txt", r.Endpoints}, {"new-endpoints.txt", r.NewEndpoints},
		{"param-candidates.txt", uniq(candidates)}, {"apis.txt", uniq(apis)}, {"js-files.txt", r.JSFiles},
		{"wordlist-params.txt", r.ParamWordlist}, {"wordlist-paths.txt", r.PathWordlist},
		{"robots-leads.txt", r.RobotsLeads}, {"js-hosts.txt", r.JSIntel.Hosts}, {"cloud-refs.txt", r.JSIntel.CloudRefs},
		{"internal-refs.txt", r.JSIntel.InternalRefs}, {"graphql-ops.txt", r.JSIntel.GraphQLOps},
		{"sourcemaps.txt", sm}, {"high-value.txt", hv}, {"favicon-pivots.txt", favicons},
	}
	for _, s := range steps {
		if err := put(s.name, s.lines); err != nil {
			return written, err
		}
	}
	js, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return written, err
	}
	for name, data := range map[string][]byte{"report.json": js, "report.md": []byte(Markdown(r))} {
		p := filepath.Join(dir, name)
		if err := WriteFile(p, data); err != nil {
			return written, err
		}
		written = append(written, p)
	}
	html, err := HTML(r)
	if err != nil {
		return written, err
	}
	p := filepath.Join(dir, "report.html")
	written = append(written, p)
	sort.Strings(written)
	return written, WriteFile(p, html)
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// HTML renders a self-contained, offline dashboard (no external assets).
func HTML(r scanner.Report) ([]byte, error) {
	t, err := template.New("r").Funcs(template.FuncMap{"join": strings.Join, "upper": strings.ToUpper}).Parse(htmlTemplate)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	data := struct {
		R      scanner.Report
		Counts map[string]int
	}{r, Counts(r)}
	if err := t.Execute(&b, data); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

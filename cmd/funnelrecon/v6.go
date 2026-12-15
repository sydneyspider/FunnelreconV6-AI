// v6 CLI helpers: scan profiles, repeatable -H, prioritized terminal output
// and webhook summaries. Rendering never prints secret values.
package main

import (
	"fmt"
	"strings"

	"funnelrecon/internal/scanner"
	"github.com/pterm/pterm"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ", ") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// applyProfile sets preset values for every flag the user did NOT set.
//
//	passive  — third-party sources + archives, minimal target traffic (probe only)
//	standard — v5 defaults + robots/sitemaps + favicon hashes
//	deep     — everything opt-in except DNS brute force (needs -brute wordlist)
//	all      — deep + dns-history + internetdb + show-secrets, biggest caps
//	           (DNS brute force still needs -brute; KEV needs -kev-file)
func applyProfile(name string, cfg *scanner.Config, explicit map[string]bool) error {
	set := func(flag string, apply func()) {
		if !explicit[flag] {
			apply()
		}
	}
	switch strings.ToLower(name) {
	case "":
		return nil
	case "passive":
		set("depth", func() { cfg.MaxDepth = 0 })
		set("max-form-pages", func() { cfg.MaxFormPages = 0 })
		set("max-secret-resources", func() { cfg.MaxSecretResources = 0 })
		set("max-js", func() { cfg.MaxJS = 0 })
		set("max-archive", func() { cfg.MaxArchive = 300 })
		set("max-hosts", func() { cfg.MaxHosts = 500 })
	case "standard":
		set("robots", func() { cfg.Robots = true })
		set("favicon", func() { cfg.Favicon = true })
		set("max-hosts", func() { cfg.MaxHosts = 150 })
	case "deep":
		set("robots", func() { cfg.Robots = true })
		set("favicon", func() { cfg.Favicon = true })
		set("sourcemaps", func() { cfg.SourceMaps = true })
		set("exposures", func() { cfg.Exposures = true })
		set("cors", func() { cfg.CORS = true })
		set("permute", func() { cfg.Permute = true })
		set("intel", func() { cfg.Intel = true })
		set("depth", func() { cfg.MaxDepth = 3 })
		set("max-hosts", func() { cfg.MaxHosts = 500 })
		set("max-urls", func() { cfg.MaxURLs = 20000 })
		set("max-js", func() { cfg.MaxJS = 600 })
		set("max-archive", func() { cfg.MaxArchive = 500 })
		set("max-form-pages", func() { cfg.MaxFormPages = 150 })
		set("max-secret-resources", func() { cfg.MaxSecretResources = 200 })
		set("max-exposure-hosts", func() { cfg.MaxExposureHosts = 75 })
		set("max-intel-hosts", func() { cfg.MaxIntelHosts = 100 })
		set("max-intel-ips", func() { cfg.MaxIntelIPs = 100 })
	case "all":
		// Superset of deep: turn on every capability that does not require an
		// external file. Providers needing API keys degrade to warnings.
		set("robots", func() { cfg.Robots = true })
		set("favicon", func() { cfg.Favicon = true })
		set("sourcemaps", func() { cfg.SourceMaps = true })
		set("exposures", func() { cfg.Exposures = true })
		set("cors", func() { cfg.CORS = true })
		set("permute", func() { cfg.Permute = true })
		set("intel", func() { cfg.Intel = true })
		set("dns-history", func() { cfg.DNSHistory = true })
		set("internetdb", func() { cfg.InternetDB = true })
		set("show-secrets", func() { cfg.ShowSecrets = true })
		set("depth", func() { cfg.MaxDepth = 3 })
		set("max-hosts", func() { cfg.MaxHosts = 500 })
		set("max-urls", func() { cfg.MaxURLs = 25000 })
		set("max-js", func() { cfg.MaxJS = 800 })
		set("max-archive", func() { cfg.MaxArchive = 500 })
		set("max-form-pages", func() { cfg.MaxFormPages = 150 })
		set("max-secret-resources", func() { cfg.MaxSecretResources = 300 })
		set("max-exposure-hosts", func() { cfg.MaxExposureHosts = 100 })
		set("max-intel-hosts", func() { cfg.MaxIntelHosts = 150 })
		set("max-intel-ips", func() { cfg.MaxIntelIPs = 150 })
		set("max-permutations", func() { cfg.MaxPermutations = 8000 })
		set("workers", func() { cfg.Workers = 20 })
	default:
		return fmt.Errorf("unknown -profile %q (passive | standard | deep | all)", name)
	}
	return nil
}

func sevColor(sev string) string {
	label := "[" + strings.ToUpper(sev) + "]"
	switch sev {
	case "critical", "high":
		return pterm.FgLightRed.Sprint(label)
	case "medium":
		return pterm.FgLightYellow.Sprint(label)
	case "low":
		return pterm.FgLightBlue.Sprint(label)
	}
	return pterm.FgLightCyan.Sprint(label)
}

func renderV6(r scanner.Report, top int) {
	s := r.Statistics
	pterm.Println(pterm.FgLightCyan.Sprint(fmt.Sprintf("v6 | high-value surfaces: %d | exposures: %d | CORS: %d | source maps: %d | JS hosts: %d | cloud refs: %d | params mined: %d | robots/sitemap leads: %d",
		s.HighValueSurfaces, s.Exposures, s.CORSFindings, s.SourceMaps, s.JSHosts, s.CloudRefs, s.Params, s.RobotsLeads)))
	if s.BruteResolved+s.PermutationsFound > 0 {
		pterm.Info.Printf("DNS discovery: brute force +%d, permutations +%d hosts\n", s.BruteResolved, s.PermutationsFound)
	}
	if r.DiffEnabled {
		pterm.Info.Printf("New since last run: hosts %d | findings %d | endpoints %d\n", len(r.NewHosts), len(r.NewFindings), len(r.NewEndpoints))
		for _, h := range r.NewHosts {
			pterm.Println(pterm.FgLightCyan.Sprint("[NEW HOST] ") + h)
		}
	}
	if len(r.HostScores) > 0 {
		pterm.Info.Println("Top attack surface:")
		for i, h := range r.HostScores {
			if i >= 10 {
				break
			}
			tech := strings.Join(h.Tech, ",")
			if len(tech) > 70 {
				tech = tech[:70] + "…"
			}
			pterm.Printf("  %4d  %-40s [%d] %s  %s\n", h.Score, h.Host, h.Status, truncate(h.Title, 40), pterm.FgLightBlue.Sprint(tech))
		}
	}
	if top > 0 && len(r.Findings) > 0 {
		pterm.Info.Printf("Prioritized leads (top %d of %d; all unverified):\n", min(top, len(r.Findings)), len(r.Findings))
		shown := 0
		for _, f := range r.Findings {
			if shown >= top {
				break
			}
			if f.Category == "parameter" && shown > top/2 {
				continue // keep room for higher-signal categories
			}
			newTag := ""
			if f.New {
				newTag = pterm.FgLightGreen.Sprint(" NEW")
			}
			pterm.Printf("  %s %s %s%s\n      %s\n", sevColor(f.Severity), pterm.FgLightMagenta.Sprint(f.Category), f.Title, newTag, f.Target)
			shown++
		}
	}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// notifyText builds a webhook summary. With -diff only NEW items are sent;
// returns "" when there is nothing worth notifying.
func notifyText(r scanner.Report, minSev string, diff bool, iteration int) string {
	threshold := scanner.SeverityRank(minSev)
	if threshold == 0 {
		threshold = scanner.SeverityRank("medium")
	}
	var lines []string
	for _, f := range r.Findings {
		if scanner.SeverityRank(f.Severity) < threshold || (diff && !f.New) {
			continue
		}
		if len(lines) >= 15 {
			lines = append(lines, "…more in report")
			break
		}
		lines = append(lines, fmt.Sprintf("• [%s] %s — %s", strings.ToUpper(f.Severity), f.Title, f.Target))
	}
	if diff && len(lines) == 0 && len(r.NewHosts) == 0 && len(r.NewEndpoints) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "🕷 FunnelRecon %s — %s (run %d)\n", r.Version, strings.Join(r.Scope, ", "), iteration)
	fmt.Fprintf(&b, "Live %d/%d hosts · %d endpoints · %d leads\n", r.Statistics.LiveHosts, r.Statistics.DiscoveredHosts, r.Statistics.URLs, len(r.Findings))
	if diff {
		fmt.Fprintf(&b, "NEW: %d hosts · %d endpoints · %d findings\n", len(r.NewHosts), len(r.NewEndpoints), len(r.NewFindings))
		for i, h := range r.NewHosts {
			if i >= 10 {
				fmt.Fprintf(&b, "  …+%d hosts\n", len(r.NewHosts)-10)
				break
			}
			fmt.Fprintf(&b, "  + %s\n", h)
		}
	}
	if len(lines) > 0 {
		b.WriteString(strings.Join(lines, "\n"))
		b.WriteString("\n")
	}
	b.WriteString("(unverified leads — confirm manually within program rules)")
	return b.String()
}

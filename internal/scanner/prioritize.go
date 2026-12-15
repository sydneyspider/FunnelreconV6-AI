// Prioritization: merges every stage's output into one ranked list of
// UNVERIFIED leads with a concrete manual next step, plus per-host attack
// surface scores. Severities are triage hints, not CVSS or proof.
package scanner

import (
	"net/url"
	"sort"
	"strings"
)

var severityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

// SeverityRank orders severities (unknown = 0).
func SeverityRank(s string) int { return severityRank[s] }

var severityWeight = map[string]int{"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 1}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return raw
}

// BuildFindings computes report.Findings and report.HostScores.
func BuildFindings(r *Report) {
	var out []Finding
	seen := map[string]bool{}
	add := func(f Finding) {
		if f.Host == "" {
			f.Host = hostOf(f.Target)
		}
		f.Key = f.Category + "|" + f.Title + "|" + f.Target
		if seen[f.Key] {
			return
		}
		seen[f.Key] = true
		out = append(out, f)
	}
	for _, t := range r.Takeovers {
		add(Finding{Severity: "high", Category: "takeover", Title: "Potential subdomain takeover (" + t.Provider + ")", Host: t.Host, Target: t.Host + " -> " + t.CNAME, Detail: t.Evidence,
			Next: "Confirm the resource is unclaimed per can-i-take-over-xyz; report with DNS evidence. Do NOT claim it unless the program explicitly allows PoC claims."})
	}
	for _, e := range r.Exposures {
		add(Finding{Severity: e.Severity, Category: "exposure", Title: e.Title, Host: e.Host, Target: e.URL, Detail: e.Evidence,
			Next: "Open the URL manually, confirm sensitive content, capture minimal evidence, and stop (do not download/use data beyond proof)."})
	}
	for _, c := range r.CORS {
		add(Finding{Severity: c.Severity, Category: "cors", Title: "CORS origin reflection", Host: c.Host, Target: c.URL, Detail: c.Detail,
			Next: "Re-test on an authenticated endpoint returning user data; build a minimal PoC page that reads your OWN test account data."})
	}
	for _, s := range r.SecretFindings {
		sev := "medium"
		if strings.EqualFold(s.Confidence, "high") {
			sev = "high"
		}
		title := "Secret indicator: " + s.Type + " (value redacted)"
		detail := "fingerprint " + s.Fingerprint + ", line " + itoa(s.Line)
		if s.Preview != "" {
			title = "Secret indicator: " + s.Type
			detail = "preview " + s.Preview + " (masked), line " + itoa(s.Line)
		}
		add(Finding{Severity: sev, Category: "secret", Title: title, Target: s.Source, Detail: detail,
			Next: "Locate it in the source privately; determine scope/impact WITHOUT authenticating with it (or only via provider-sanctioned read-only checks if the program allows)."})
	}
	for _, m := range r.SourceMaps {
		sev := "low"
		if m.HasContent {
			sev = "medium"
		}
		add(Finding{Severity: sev, Category: "sourcemap", Title: "Exposed JavaScript source map", Target: m.URL, Detail: itoa(m.Sources) + " original sources; embedded content=" + boolStr(m.HasContent),
			Next: "Reconstruct sources locally (e.g. sourcemapper) and review for hidden routes, feature flags, auth logic and keys."})
	}
	for _, p := range r.Profiles {
		for _, hv := range p.HighValue {
			add(Finding{Severity: "medium", Category: "surface", Title: "High-value surface: " + hv, Host: p.Host, Target: p.URL, Detail: p.Title,
				Next: "Check version against known CVEs, default/weak auth policy, and unauthenticated API routes (non-destructively)."})
		}
		for _, is := range p.Issues {
			if is.Severity == "info" {
				continue
			}
			add(Finding{Severity: is.Severity, Category: "headers", Title: is.ID, Host: p.Host, Target: p.URL, Detail: is.Detail})
		}
		for _, t := range p.Tech {
			if t.Version != "" && (t.Category == "server" || t.Category == "framework" || t.Category == "panel" || t.Category == "cms") {
				add(Finding{Severity: "info", Category: "version", Title: t.Name + " " + t.Version, Host: p.Host, Target: p.URL,
					Next: "Look up this exact version in NVD/vendor advisories; versions in banners can be stale or backported."})
			}
		}
	}
	for _, ref := range r.JSIntel.InternalRefs {
		add(Finding{Severity: "low", Category: "js-intel", Title: "Internal/staging reference in JavaScript", Target: ref,
			Next: "Check whether the referenced host is in scope and resolves publicly; never target out-of-scope or private hosts."})
	}
	for _, ref := range r.JSIntel.CloudRefs {
		add(Finding{Severity: "info", Category: "cloud", Title: "Cloud storage reference", Target: ref,
			Next: "Verify the bucket belongs to the target and is in scope before any permission testing; dangling buckets may be takeover candidates."})
	}
	for _, c := range r.Candidates {
		sev := "low"
		if c.Risk == "API DISCOVERY" {
			sev = "info"
		}
		title := "Parameter lead: " + strings.Join(c.Tags, ", ")
		if c.Method != "" {
			title = c.Method + " " + title
		}
		add(Finding{Severity: sev, Category: "parameter", Title: title, Target: c.URL, Detail: strings.Join(c.Signals, "; "),
			Next: "Manually test within program rules (e.g. Burp); name-based signal only."})
	}
	newSet := map[string]bool{}
	for _, k := range r.NewFindings {
		newSet[k] = true
	}
	for i := range out {
		out[i].New = newSet[out[i].Key]
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity)
		if a != b {
			return a > b
		}
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Target < out[j].Target
	})
	r.Findings = out
	r.HostScores = scoreHosts(r, out)
}

func scoreHosts(r *Report, findings []Finding) []HostScore {
	byHost := map[string]*HostScore{}
	get := func(h string) *HostScore {
		if byHost[h] == nil {
			byHost[h] = &HostScore{Host: h}
		}
		return byHost[h]
	}
	for _, p := range r.Profiles {
		hs := get(p.Host)
		hs.Status, hs.Title = p.Status, p.Title
		for _, t := range p.Tech {
			hs.Tech = append(hs.Tech, t.Name)
		}
		hs.Score += 2 * len(p.HighValue)
	}
	known := map[string]bool{}
	for _, h := range r.Hosts {
		known[h] = true
	}
	for _, h := range r.LiveHosts {
		known[h] = true
	}
	for _, f := range findings {
		if f.Host == "" || (!known[f.Host] && byHost[f.Host] == nil) {
			continue // e.g. cloud buckets / JS refs are not scored as scope hosts
		}
		hs := get(f.Host)
		hs.Score += severityWeight[f.Severity]
		hs.Findings++
	}
	for _, raw := range r.Endpoints {
		if h := hostOf(raw); byHost[h] != nil {
			byHost[h].Score++
		}
	}
	out := make([]HostScore, 0, len(byHost))
	for _, hs := range byHost {
		out = append(out, *hs)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func boolStr(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

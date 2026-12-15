// Package fingerprint profiles an HTTP response FunnelRecon already
// received: title, technologies (with versions), CDN/WAF, high-value panels,
// and passive security-header / cookie / CORS observations. It sends no
// traffic. Findings are triage leads, never confirmed vulnerabilities.
package fingerprint

import (
	"html"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// Tech is one detected technology.
type Tech struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Version  string `json:"version,omitempty"`
}

// Issue is a passive observation with a triage severity hint.
type Issue struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // info | low | medium | high (lead severity)
	Detail   string `json:"detail"`
}

// Profile summarizes one probed host.
type Profile struct {
	Host          string   `json:"host"`
	URL           string   `json:"url"`
	Status        int      `json:"status"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	ContentType   string   `json:"content_type,omitempty"`
	ContentLength int      `json:"content_length"`
	Tech          []Tech   `json:"tech,omitempty"`
	CDN           []string `json:"cdn,omitempty"`
	WAF           []string `json:"waf,omitempty"`
	HighValue     []string `json:"high_value_surfaces,omitempty"`
	Issues        []Issue  `json:"issues,omitempty"`
	Interesting   []string `json:"interesting_headers,omitempty"`
	FaviconMMH3   *int32   `json:"favicon_mmh3,omitempty"`
	ShodanQuery   string   `json:"shodan_favicon_query,omitempty"`
}

var titleRE = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var spaceRE = regexp.MustCompile(`\s+`)

// Title extracts a cleaned <title>.
func Title(body []byte) string {
	m := titleRE.FindSubmatch(limit(body, 256<<10))
	if m == nil {
		return ""
	}
	t := strings.TrimSpace(spaceRE.ReplaceAllString(html.UnescapeString(string(m[1])), " "))
	if len(t) > 160 {
		t = t[:160] + "…"
	}
	return t
}

// Analyze builds a profile from a response. headers may be nil.
func Analyze(host, rawURL string, status int, headers http.Header, body []byte) Profile {
	if headers == nil {
		headers = http.Header{}
	}
	p := Profile{Host: host, URL: rawURL, Status: status, Title: Title(body), Server: headers.Get("Server"), ContentType: headers.Get("Content-Type"), ContentLength: len(body)}
	cookies := cookieNames(headers)
	b := limit(body, 512<<10)
	seen := map[string]bool{}
	hv := map[string]bool{}
	for _, r := range Rules {
		ok, version := matchRule(r, headers, cookies, b)
		if !ok || seen[r.Name] {
			continue
		}
		seen[r.Name] = true
		p.Tech = append(p.Tech, Tech{Name: r.Name, Category: r.Category, Version: version})
		switch r.Category {
		case "cdn":
			p.CDN = append(p.CDN, r.Name)
		case "waf":
			p.WAF = append(p.WAF, r.Name)
		}
		if r.HighValue && !hv[r.Name] {
			hv[r.Name] = true
			p.HighValue = append(p.HighValue, r.Name)
		}
	}
	sort.Slice(p.Tech, func(i, j int) bool { return p.Tech[i].Category+p.Tech[i].Name < p.Tech[j].Category+p.Tech[j].Name })
	p.Issues = Audit(rawURL, headers)
	for _, name := range []string{"X-Backend-Server", "X-Upstream", "X-Server", "X-Debug", "X-Debug-Token", "X-Debug-Token-Link", "X-Forwarded-Server", "X-Host", "X-Original-Host", "X-Cache-Debug", "X-Amz-Bucket-Region", "X-Envoy-Upstream-Service-Time", "X-Kubernetes-Pf-Flowschema-Uid", "X-Generator", "X-Drupal-Dynamic-Cache", "X-Varnish"} {
		if v := headers.Get(name); v != "" {
			if len(v) > 120 {
				v = v[:120]
			}
			p.Interesting = append(p.Interesting, name+": "+v)
		}
	}
	return p
}

func matchRule(r Rule, headers http.Header, cookies []string, body []byte) (bool, string) {
	for name, rx := range r.Headers {
		for _, v := range headers.Values(name) {
			if m := rx.FindStringSubmatch(v); m != nil {
				return true, group1(m)
			}
		}
	}
	if r.Cookies != nil {
		for _, c := range cookies {
			if r.Cookies.MatchString(c) {
				return true, ""
			}
		}
	}
	if r.Body != nil {
		if m := r.Body.FindSubmatch(body); m != nil {
			v := ""
			if len(m) > 1 {
				v = string(m[1])
			}
			return true, v
		}
	}
	return false, ""
}

func group1(m []string) string {
	if len(m) > 1 {
		return m[1]
	}
	return ""
}

func cookieNames(h http.Header) []string {
	var out []string
	for _, line := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(line, "=")
		out = append(out, strings.TrimSpace(name))
	}
	return out
}

var versionRE = regexp.MustCompile(`\d+\.\d+`)
var sessionCookie = regexp.MustCompile(`(?i)sess|sid|auth|token|jwt|login|remember`)

// Audit performs passive header, cookie and CORS checks on one response.
func Audit(rawURL string, h http.Header) []Issue {
	var out []Issue
	https := strings.HasPrefix(strings.ToLower(rawURL), "https://")
	add := func(id, sev, detail string) { out = append(out, Issue{ID: id, Severity: sev, Detail: detail}) }
	if https && h.Get("Strict-Transport-Security") == "" {
		add("missing-hsts", "info", "HTTPS response without Strict-Transport-Security")
	}
	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		add("missing-csp", "info", "No Content-Security-Policy header")
	} else if strings.Contains(csp, "'unsafe-inline'") && strings.Contains(csp, "script-src") {
		add("weak-csp", "info", "CSP script-src allows 'unsafe-inline'")
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
		add("clickjacking-headers", "low", "No X-Frame-Options or CSP frame-ancestors (verify sensitive actions before reporting)")
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		add("missing-nosniff", "info", "X-Content-Type-Options: nosniff not set")
	}
	for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"} {
		if v := h.Get(name); v != "" && versionRE.MatchString(v) {
			add("version-disclosure", "low", name+": "+trim(v, 80))
		}
	}
	acao := h.Get("Access-Control-Allow-Origin")
	acac := strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true")
	switch {
	case acao == "null" && acac:
		add("cors-null-origin-credentials", "medium", "ACAO: null with credentials allowed (sandboxed-iframe origin may read responses)")
	case acao == "*" && acac:
		add("cors-wildcard-credentials", "low", "ACAO: * with ACAC: true (browsers block this combination; check for origin reflection)")
	case acao == "*":
		add("cors-wildcard", "info", "ACAO: * (fine for public data; check authenticated endpoints)")
	}
	for _, line := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(line, "=")
		name = strings.TrimSpace(name)
		if !sessionCookie.MatchString(name) {
			continue
		}
		low := strings.ToLower(line)
		var missing []string
		if https && !strings.Contains(low, "; secure") && !strings.HasSuffix(low, ";secure") && !strings.Contains(low, ";secure;") {
			missing = append(missing, "Secure")
		}
		if !strings.Contains(low, "httponly") {
			missing = append(missing, "HttpOnly")
		}
		if !strings.Contains(low, "samesite") {
			missing = append(missing, "SameSite")
		}
		if len(missing) > 0 {
			add("cookie-flags", "low", "Session-like cookie "+name+" missing "+strings.Join(missing, ", "))
		}
	}
	return out
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func limit(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

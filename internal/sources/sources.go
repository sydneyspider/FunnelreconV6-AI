// Package sources adds passive, third-party subdomain and URL providers.
// Every request goes through the caller's Fetch, which in FunnelRecon is the
// scoped client's provider mode: HTTPS-only, allowlisted hosts, global rate
// limiter, bounded body. API keys are injected as headers by that client and
// are never placed in URLs or reports. Results are names only; the scanner
// filters every name through the authorized scope before using it.
package sources

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Fetch retrieves a provider URL and returns its (bounded) body.
type Fetch func(ctx context.Context, rawURL string) ([]byte, error)

// Result is one provider's raw answer. Names are unvalidated.
type Result struct {
	Source string
	Names  []string
	Err    error
}

// Provider describes one passive subdomain source.
type Provider struct {
	Name   string
	EnvKey string // non-empty: only runs when this environment variable is set
	URL    func(root string, limit int) string
	Parse  func(root string, body []byte) ([]string, error)
}

// Hosts lists every provider hostname so the HTTP client can allowlist them.
var Hosts = []string{
	"api.certspotter.com", "api.hackertarget.com", "jldc.me", "urlscan.io",
	"www.virustotal.com", "dns.projectdiscovery.io", "api.securitytrails.com",
	"web.archive.org", "otx.alienvault.com",
}

// SubdomainProviders are additive to the original crt.sh + OTX enumeration.
var SubdomainProviders = []Provider{
	{Name: "CertSpotter", URL: func(r string, _ int) string {
		return "https://api.certspotter.com/v1/issuances?" + url.Values{"domain": {r}, "include_subdomains": {"true"}, "expand": {"dns_names"}}.Encode()
	}, Parse: ParseCertSpotter},
	{Name: "HackerTarget", URL: func(r string, _ int) string {
		return "https://api.hackertarget.com/hostsearch/?q=" + url.QueryEscape(r)
	}, Parse: ParseHackerTarget},
	{Name: "Anubis", URL: func(r string, _ int) string {
		return "https://jldc.me/anubis/subdomains/" + url.PathEscape(r)
	}, Parse: ParseStringArray},
	{Name: "urlscan", URL: func(r string, limit int) string {
		return "https://urlscan.io/api/v1/search/?" + url.Values{"q": {"domain:" + r}, "size": {strconv.Itoa(clamp(limit, 10, 1000))}}.Encode()
	}, Parse: ParseURLScanHosts},
	{Name: "Wayback-subdomains", URL: func(r string, limit int) string {
		return "https://web.archive.org/cdx/search/cdx?" + url.Values{"url": {"*." + r}, "output": {"txt"}, "fl": {"original"}, "collapse": {"urlkey"}, "limit": {strconv.Itoa(clamp(limit*20, 100, 50000))}}.Encode()
	}, Parse: ParseURLLinesHosts},
	{Name: "VirusTotal", EnvKey: "VIRUSTOTAL_API_KEY", URL: func(r string, _ int) string {
		return "https://www.virustotal.com/api/v3/domains/" + url.PathEscape(r) + "/subdomains?limit=40"
	}, Parse: ParseVirusTotal},
	{Name: "SecurityTrails", EnvKey: "SECURITYTRAILS_API_KEY", URL: func(r string, _ int) string {
		return "https://api.securitytrails.com/v1/domain/" + url.PathEscape(r) + "/subdomains?children_only=false"
	}, Parse: ParsePrefixList},
	{Name: "Chaos", EnvKey: "CHAOS_API_KEY", URL: func(r string, _ int) string {
		return "https://dns.projectdiscovery.io/dns/" + url.PathEscape(r) + "/subdomains"
	}, Parse: ParsePrefixList},
}

// Subdomains queries every enabled provider concurrently. The caller's Fetch
// enforces the global rate limit, so concurrency here never exceeds -rps.
func Subdomains(ctx context.Context, root string, limit int, fetch Fetch, providers []Provider) []Result {
	var wg sync.WaitGroup
	out := make(chan Result, len(providers))
	for _, p := range providers {
		if p.EnvKey != "" && os.Getenv(p.EnvKey) == "" {
			continue
		}
		wg.Add(1)
		go func(p Provider) {
			defer wg.Done()
			body, err := fetch(ctx, p.URL(root, limit))
			if err != nil {
				out <- Result{Source: p.Name, Err: err}
				return
			}
			names, err := p.Parse(root, body)
			out <- Result{Source: p.Name, Names: names, Err: err}
		}(p)
	}
	wg.Wait()
	close(out)
	results := []Result{}
	for r := range out {
		results = append(results, r)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Source < results[j].Source })
	return results
}

// URLs gathers additional historical URL leads for one host (gau-style).
func URLs(ctx context.Context, host string, limit int, fetch Fetch) ([]string, []string) {
	if limit < 1 {
		return nil, nil
	}
	type job struct {
		name  string
		url   string
		parse func([]byte) ([]string, error)
	}
	jobs := []job{
		{"OTX-urls", "https://otx.alienvault.com/api/v1/indicators/hostname/" + url.PathEscape(host) + "/url_list?" + url.Values{"limit": {strconv.Itoa(clamp(limit, 1, 500))}, "page": {"1"}}.Encode(), ParseOTXURLs},
		{"urlscan-urls", "https://urlscan.io/api/v1/search/?" + url.Values{"q": {"page.domain:" + host}, "size": {strconv.Itoa(clamp(limit, 10, 1000))}}.Encode(), ParseURLScanURLs},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	set := map[string]bool{}
	var warnings []string
	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			body, err := fetch(ctx, j.url)
			var urls []string
			if err == nil {
				urls, err = j.parse(body)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s for %s: %v", j.name, host, err))
				return
			}
			n := 0
			for _, u := range urls {
				if n >= limit {
					break
				}
				if strings.HasPrefix(u, "http") && !set[u] {
					set[u] = true
					n++
				}
			}
		}(j)
	}
	wg.Wait()
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	sort.Strings(out)
	sort.Strings(warnings)
	return out, warnings
}

// ---- parsers (pure, unit-tested) ----

func ParseCertSpotter(_ string, b []byte) ([]string, error) {
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(b, &rows); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.DNSNames...)
	}
	return out, nil
}

func ParseHackerTarget(_ string, b []byte) ([]string, error) {
	text := strings.TrimSpace(string(b))
	low := strings.ToLower(text)
	if strings.HasPrefix(low, "error") || strings.Contains(low, "api count exceeded") {
		return nil, errors.New(firstLine(text))
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		host, _, _ := strings.Cut(sc.Text(), ",")
		if host = strings.TrimSpace(host); host != "" {
			out = append(out, host)
		}
	}
	return out, sc.Err()
}

func ParseStringArray(_ string, b []byte) ([]string, error) {
	var out []string
	return out, json.Unmarshal(b, &out)
}

type urlscanReply struct {
	Results []struct {
		Page struct {
			Domain string `json:"domain"`
			URL    string `json:"url"`
		} `json:"page"`
		Task struct {
			Domain string `json:"domain"`
			URL    string `json:"url"`
		} `json:"task"`
	} `json:"results"`
}

func ParseURLScanHosts(_ string, b []byte) ([]string, error) {
	var r urlscanReply
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []string
	for _, x := range r.Results {
		out = append(out, x.Page.Domain, x.Task.Domain)
	}
	return out, nil
}

func ParseURLScanURLs(b []byte) ([]string, error) {
	var r urlscanReply
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	var out []string
	for _, x := range r.Results {
		out = append(out, x.Page.URL, x.Task.URL)
	}
	return out, nil
}

// ParseURLLinesHosts extracts hostnames from one-URL-per-line text.
func ParseURLLinesHosts(_ string, b []byte) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !strings.Contains(line, "://") {
			line = "http://" + line
		}
		if u, err := url.Parse(line); err == nil && u.Hostname() != "" {
			out = append(out, u.Hostname())
		}
	}
	return out, sc.Err()
}

func ParseVirusTotal(_ string, b []byte) ([]string, error) {
	var r struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(r.Data))
	for _, d := range r.Data {
		out = append(out, d.ID)
	}
	return out, nil
}

// ParsePrefixList handles {"subdomains":["www","api"]} (SecurityTrails, Chaos).
func ParsePrefixList(root string, b []byte) ([]string, error) {
	var r struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(r.Subdomains))
	for _, p := range r.Subdomains {
		p = strings.Trim(strings.TrimSpace(p), ".")
		if p == "" {
			continue
		}
		if p == root || strings.HasSuffix(p, "."+root) {
			out = append(out, p)
		} else {
			out = append(out, p+"."+root)
		}
	}
	return out, nil
}

func ParseOTXURLs(b []byte) ([]string, error) {
	var r struct {
		URLList []struct {
			URL string `json:"url"`
		} `json:"url_list"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(r.URLList))
	for _, x := range r.URLList {
		out = append(out, x.URL)
	}
	return out, nil
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	if len(line) > 120 {
		line = line[:120]
	}
	return line
}

// Package exposure runs a small, curated set of well-known misconfiguration
// checks (exposed VCS metadata, env files, debug endpoints, API docs...).
// OPT-IN ONLY (-exposures). Every check is a single GET to a fixed, documented
// path on an in-scope live host; there are no payloads, no wordlist
// brute-forcing, and matched file CONTENTS ARE NEVER STORED OR PRINTED —
// only the URL, check ID and a short, value-free evidence label.
// A per-host soft-404 baseline drops catch-all responses.
package exposure

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Response is what a check needs from one GET.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Fetch performs one scoped GET with optional extra request headers.
type Fetch func(ctx context.Context, rawURL string, headers map[string]string) (Response, error)

// Check is one curated exposure probe.
type Check struct {
	ID       string
	Path     string
	Severity string // lead severity: info | low | medium | high
	Title    string
	Match    func(r Response) bool
}

// Finding is a value-free exposure lead.
type Finding struct {
	Host     string `json:"host"`
	URL      string `json:"url"`
	ID       string `json:"id"`
	Title    string `json:"title"`
	Severity string `json:"severity"`
	Status   int    `json:"status"`
	Evidence string `json:"evidence"`
	Note     string `json:"note"`
}

func contains(s ...string) func(Response) bool {
	return func(r Response) bool {
		if r.Status != 200 {
			return false
		}
		for _, x := range s {
			if !bytes.Contains(r.Body, []byte(x)) {
				return false
			}
		}
		return true
	}
}
func prefix(p string) func(Response) bool {
	return func(r Response) bool { return r.Status == 200 && bytes.HasPrefix(r.Body, []byte(p)) }
}
func rx(pattern string) func(Response) bool {
	re := regexp.MustCompile(pattern)
	return func(r Response) bool { return r.Status == 200 && re.Match(r.Body) && !looksHTML(r) }
}
func rxHTML(pattern string) func(Response) bool {
	re := regexp.MustCompile(pattern)
	return func(r Response) bool { return r.Status == 200 && re.Match(r.Body) }
}
func notHTML(f func(Response) bool) func(Response) bool {
	return func(r Response) bool { return f(r) && !looksHTML(r) }
}
func looksHTML(r Response) bool {
	head := bytes.ToLower(bytes.TrimSpace(r.Body[:min(len(r.Body), 512)]))
	return bytes.HasPrefix(head, []byte("<!doctype html")) || bytes.HasPrefix(head, []byte("<html")) || strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html")
}
func jsonKeys(keys ...string) func(Response) bool {
	return func(r Response) bool {
		if r.Status != 200 || looksHTML(r) {
			return false
		}
		for _, k := range keys {
			if !bytes.Contains(r.Body, []byte(`"`+k+`"`)) {
				return false
			}
		}
		return true
	}
}

var graphqlRE = regexp.MustCompile(`(?i)must provide (?:a )?query|GET query missing|"errors"\s*:\s*\[|graphiql|graphql-playground`)

// Checks is the curated list. Keep it short, high-signal and content-verified.
var Checks = []Check{
	{"git-head", "/.git/HEAD", "high", "Exposed Git repository metadata", notHTML(rx(`^ref: refs/|^[0-9a-f]{40}\s*$`))},
	{"git-config", "/.git/config", "high", "Exposed Git config", rx(`\[core\]`)},
	{"svn-wcdb", "/.svn/wc.db", "high", "Exposed Subversion working copy DB", prefix("SQLite format 3")},
	{"hg-requires", "/.hg/requires", "high", "Exposed Mercurial repository", rx(`(?m)^(?:revlogv1|store|fncache|dotencode)$`)},
	{"env-file", "/.env", "high", "Exposed .env file", rx(`(?m)^(?:export\s+)?[A-Z][A-Z0-9_]{2,}=\S`)},
	{"aws-credentials", "/.aws/credentials", "high", "Exposed AWS credentials file", rx(`(?mi)^aws_access_key_id\s*=`)},
	{"npmrc", "/.npmrc", "medium", "Exposed .npmrc", rx(`(?m)(?:_authToken|registry)\s*=`)},
	{"ds-store", "/.DS_Store", "medium", "Exposed .DS_Store (directory listing leak)", func(r Response) bool {
		return r.Status == 200 && bytes.HasPrefix(r.Body, []byte("\x00\x00\x00\x01Bud1"))
	}},
	{"docker-compose", "/docker-compose.yml", "medium", "Exposed docker-compose.yml", rx(`(?m)^services:\s*$`)},
	{"dockerfile", "/Dockerfile", "low", "Exposed Dockerfile", rx(`(?m)^FROM\s+\S+`)},
	{"gitlab-ci", "/.gitlab-ci.yml", "medium", "Exposed CI pipeline config", rx(`(?m)^(?:stages|script|image|variables):`)},
	{"github-workflows", "/.github/workflows/main.yml", "low", "Exposed GitHub Actions workflow", rx(`(?m)^(?:on|jobs):`)},
	{"package-json", "/package.json", "low", "Exposed package.json (dependency inventory)", jsonKeys("dependencies")},
	{"composer-json", "/composer.json", "low", "Exposed composer.json", jsonKeys("require")},
	{"web-config", "/web.config", "medium", "Exposed IIS web.config", rx(`<configuration[\s>]`)},
	{"sql-dump", "/dump.sql", "high", "Exposed SQL dump", rx(`(?i)(?:CREATE TABLE|INSERT INTO|-- MySQL dump)`)},
	{"backup-zip", "/backup.zip", "high", "Exposed backup archive", prefix("PK\x03\x04")},
	{"laravel-log", "/storage/logs/laravel.log", "high", "Exposed Laravel log", rx(`\[\d{4}-\d{2}-\d{2} [\d:]+\] \w+\.(?:ERROR|INFO|WARNING)`)},
	{"phpinfo", "/phpinfo.php", "high", "phpinfo() page", contains("PHP Version", "phpinfo")},
	{"phpinfo-info", "/info.php", "high", "phpinfo() page", contains("PHP Version", "phpinfo")},
	{"server-status", "/server-status", "medium", "Apache server-status", contains("Apache Server Status")},
	{"actuator", "/actuator", "medium", "Spring Boot Actuator index", jsonKeys("_links")},
	{"actuator-env", "/actuator/env", "high", "Spring Boot Actuator env", jsonKeys("propertySources")},
	{"actuator-heapdump-head", "/actuator/heapdump", "high", "Spring Boot heapdump endpoint", func(r Response) bool { return r.Status == 200 && bytes.HasPrefix(r.Body, []byte("JAVA PROFILE")) }},
	{"pprof", "/debug/pprof/", "medium", "Go pprof debug endpoint", contains("Types of profiles available")},
	{"prometheus-metrics", "/metrics", "low", "Prometheus metrics", rx(`(?m)^# (?:HELP|TYPE) \w+`)},
	{"werkzeug-console", "/console", "high", "Werkzeug interactive debugger", contains("Werkzeug", "console")},
	{"laravel-ignition", "/_ignition/health-check", "high", "Laravel Ignition endpoint", jsonKeys("can_execute_commands")},
	{"laravel-telescope", "/telescope/requests", "medium", "Laravel Telescope", rxHTML(`(?i)<title>\s*Telescope`)},
	{"elmah", "/elmah.axd", "high", "ELMAH error log", contains("Error Log for")},
	{"trace-axd", "/trace.axd", "high", "ASP.NET trace", contains("Application Trace")},
	{"swagger-json", "/swagger.json", "medium", "OpenAPI/Swagger spec", jsonKeys("paths")},
	{"openapi-json", "/openapi.json", "medium", "OpenAPI spec", jsonKeys("paths")},
	{"api-docs-v2", "/v2/api-docs", "medium", "Springfox OpenAPI spec", jsonKeys("paths")},
	{"api-docs-v3", "/v3/api-docs", "medium", "springdoc OpenAPI spec", jsonKeys("paths")},
	{"swagger-ui", "/swagger-ui.html", "low", "Swagger UI", rxHTML(`(?i)swagger-ui`)},
	{"graphql-get", "/graphql", "medium", "GraphQL endpoint", func(r Response) bool {
		return (r.Status == 200 || r.Status == 400 || r.Status == 405) && graphqlRE.Match(r.Body)
	}},
	{"wp-users", "/wp-json/wp/v2/users", "low", "WordPress REST user listing", func(r Response) bool {
		return r.Status == 200 && bytes.HasPrefix(bytes.TrimSpace(r.Body), []byte("[")) && bytes.Contains(r.Body, []byte(`"slug"`))
	}},
	{"wp-xmlrpc", "/xmlrpc.php", "info", "WordPress XML-RPC enabled", contains("XML-RPC server accepts POST requests only")},
	{"crossdomain", "/crossdomain.xml", "low", "Permissive crossdomain.xml", rxHTML(`allow-access-from\s+domain="\*"`)},
	{"openid-config", "/.well-known/openid-configuration", "info", "OpenID configuration (auth endpoints map)", jsonKeys("issuer")},
	{"security-txt", "/.well-known/security.txt", "info", "security.txt (program contact/policy)", rx(`(?mi)^Contact:`)},
	{"vscode-sftp", "/.vscode/sftp.json", "high", "Exposed editor SFTP config", jsonKeys("host")},
}

// Run executes the checks on each base URL (e.g. https://host/) with a
// bounded worker pool. fetch must enforce scope and the global rate limit.
func Run(ctx context.Context, bases []string, workers int, fetch Fetch, emit func(string)) ([]Finding, []string) {
	if workers < 1 {
		workers = 1
	}
	type job struct{ base string }
	jobs := make(chan job)
	var mu sync.Mutex
	var findings []Finding
	var warnings []string
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				fs, ws := runHost(ctx, j.base, fetch, emit)
				mu.Lock()
				findings = append(findings, fs...)
				warnings = append(warnings, ws...)
				mu.Unlock()
			}
		}()
	}
	for _, b := range bases {
		if ctx.Err() != nil {
			break
		}
		jobs <- job{b}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(findings, func(i, j int) bool { return findings[i].URL < findings[j].URL })
	return findings, warnings
}

func runHost(ctx context.Context, base string, fetch Fetch, emit func(string)) ([]Finding, []string) {
	base = strings.TrimRight(base, "/")
	host := strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	baseline, _ := fetch(ctx, base+"/funnelrecon-"+randomToken()+".notfound", nil)
	baseHash := digest(baseline.Body)
	var out []Finding
	for _, c := range Checks {
		if ctx.Err() != nil {
			break
		}
		r, err := fetch(ctx, base+c.Path, nil)
		if err != nil && r.Status == 0 {
			continue
		}
		if len(r.Body) > 0 && baseline.Status == r.Status && digest(r.Body) == baseHash {
			continue // catch-all / soft-404 page
		}
		if c.Match(r) {
			f := Finding{Host: host, URL: base + c.Path, ID: c.ID, Title: c.Title, Severity: c.Severity, Status: r.Status,
				Evidence: "content signature matched (contents not stored)",
				Note:     "unverified lead: confirm manually and check program rules before accessing further"}
			out = append(out, f)
			if emit != nil {
				emit("EXPOSURE " + c.ID + " " + f.URL)
			}
		}
	}
	return out, nil
}

// CORSFinding records origin reflection observed with a benign probe origin.
type CORSFinding struct {
	Host        string `json:"host"`
	URL         string `json:"url"`
	Severity    string `json:"severity"`
	Detail      string `json:"detail"`
	Credentials bool   `json:"credentials"`
}

// CheckCORS sends ONE GET with an arbitrary, non-resolvable Origin and checks
// whether it is reflected (classic misconfiguration). Also checks "null".
func CheckCORS(ctx context.Context, base string, fetch Fetch) []CORSFinding {
	base = strings.TrimRight(base, "/") + "/"
	host := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://"), "/")
	var out []CORSFinding
	for _, origin := range []string{"https://" + randomToken() + ".funnelrecon-cors.invalid", "null"} {
		r, err := fetch(ctx, base, map[string]string{"Origin": origin})
		if err != nil && r.Status == 0 {
			continue
		}
		acao := r.Header.Get("Access-Control-Allow-Origin")
		creds := strings.EqualFold(r.Header.Get("Access-Control-Allow-Credentials"), "true")
		if acao == "" || acao != origin {
			continue
		}
		sev, detail := "medium", "Arbitrary Origin reflected in ACAO"
		if origin == "null" {
			detail = "Origin: null accepted"
		}
		if creds {
			sev, detail = "high", detail+" WITH Access-Control-Allow-Credentials: true — test on authenticated endpoints"
		}
		out = append(out, CORSFinding{Host: host, URL: base, Severity: sev, Detail: detail, Credentials: creds})
	}
	return out
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

func randomToken() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

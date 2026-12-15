// Package jsintel performs deeper, offline analysis of JavaScript (and other
// text) bodies: LinkFinder-style endpoint extraction, parameter-name mining,
// source-map discovery, cloud storage references, in-scope hostnames,
// internal/staging host references and GraphQL operation names.
// It never evaluates code and never returns credential values (secret
// detection stays in internal/secretanalyzer, which redacts).
package jsintel

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Intel is the structured result for one body.
type Intel struct {
	Endpoints    []string `json:"endpoints,omitempty"`
	Params       []string `json:"params,omitempty"`
	SourceMap    string   `json:"source_map,omitempty"`
	CloudRefs    []string `json:"cloud_refs,omitempty"`
	Hosts        []string `json:"hosts,omitempty"`         // hostnames under the given roots
	InternalRefs []string `json:"internal_refs,omitempty"` // localhost / RFC1918 / dev-staging names
	GraphQLOps   []string `json:"graphql_operations,omitempty"`
}

// LinkFinder-derived pattern: absolute URLs, root/relative paths, and
// filenames with common server-side extensions inside string literals.
var endpointRE = regexp.MustCompile(`(?:"|'|` + "`" + `)((?:[a-zA-Z]{1,10}://|//)[^"'` + "`" + `/\s]{1,255}\.[a-zA-Z]{2,24}[^"'` + "`" + `\s]{0,512}|(?:/|\.\./|\./)[^"'` + "`" + `><,;|()\s*\[\]]{1,512}|[a-zA-Z0-9_\-/]{1,128}/[a-zA-Z0-9_\-/.]{1,256}\.(?:php|asp|aspx|jsp|json|action|html|htm|do|cgi|xml|ya?ml|txt|graphql)(?:[?#][^"'` + "`" + `]{0,256})?|[a-zA-Z0-9_\-]{1,64}\.(?:php|aspx?|jsp|json|action|do|cgi)(?:\?[^"'` + "`" + `]{0,256})?)(?:"|'|` + "`" + `)`)

var noiseRE = regexp.MustCompile(`(?i)^(?:text|application|image|audio|video|font|multipart)/[a-z0-9.+-]+$|^\./?$|^/+$|^//$|^[./]*node_modules/|\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|mp4|mp3)(?:\?|$)|^/[a-z]{1,3}/$|^\d+/\d+$|^[MLHVCSQTAZmlhvcsqtaz0-9.,\-\s]+$`)

var paramPatterns = []*regexp.Regexp{
	regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_.\-\[\]]{0,40})=`),
	regexp.MustCompile(`(?:searchParams|URLSearchParams\([^)]*\)|params|query)\.(?:get|set|append|has|getAll)\(\s*["']([a-zA-Z_][a-zA-Z0-9_.\-]{0,40})["']`),
	regexp.MustCompile(`(?:FormData|formData|fd|form)\.(?:append|set)\(\s*["']([a-zA-Z_][a-zA-Z0-9_.\-\[\]]{0,40})["']`),
	regexp.MustCompile(`(?:params|query|data|body|variables|qs)\s*:\s*\{\s*["']?([a-zA-Z_][a-zA-Z0-9_]{0,40})["']?\s*:`),
	regexp.MustCompile(`name=["']([a-zA-Z_][a-zA-Z0-9_.\-\[\]]{0,40})["']`),
}

var sourceMapRE = regexp.MustCompile(`(?m)[#@]\s*sourceMappingURL=([^\s'"]+)\s*$`)

var cloudREs = []*regexp.Regexp{
	regexp.MustCompile(`[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]\.s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com`),
	regexp.MustCompile(`s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com/[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]`),
	regexp.MustCompile(`storage\.googleapis\.com/[a-z0-9][a-z0-9._\-]{1,220}[a-z0-9]`),
	regexp.MustCompile(`[a-z0-9][a-z0-9._\-]{1,61}\.storage\.googleapis\.com`),
	regexp.MustCompile(`[a-z0-9]{3,24}\.blob\.core\.windows\.net(?:/[a-z0-9\-]{3,63})?`),
	regexp.MustCompile(`[a-z0-9][a-z0-9\-]{1,61}\.(?:[a-z0-9\-]+\.)?digitaloceanspaces\.com`),
	regexp.MustCompile(`[a-z0-9][a-z0-9\-]{1,61}\.firebaseio\.com`),
	regexp.MustCompile(`[a-z0-9][a-z0-9\-]{1,61}\.appspot\.com`),
	regexp.MustCompile(`[a-z0-9]{8,}\.cloudfront\.net`),
	regexp.MustCompile(`[a-z0-9][a-z0-9\-]{1,61}\.r2\.(?:cloudflarestorage\.com|dev)`),
}

var hostRE = regexp.MustCompile(`(?i)(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}`)
var internalRE = regexp.MustCompile(`(?i)\b(?:https?://)?(?:localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{2,5})?(?:/[^\s"'` + "`" + `]{0,80})?`)
var envHostRE = regexp.MustCompile(`(?i)\b(?:[a-z0-9\-]+\.)*(?:dev|develop|development|stage|staging|stg|qa|uat|test|sandbox|preprod|pre-prod|internal|intranet|corp|admin)[a-z0-9\-]*\.(?:[a-z0-9\-]+\.)+[a-z]{2,24}\b`)
var gqlRE = regexp.MustCompile(`\b(query|mutation|subscription)\s+([A-Z_a-z][A-Za-z0-9_]{2,80})\s*[({]`)

// Analyze extracts intel. roots are the in-scope DNS roots used to recognize
// related hostnames (pass scope wildcard roots and exact hosts).
func Analyze(body []byte, roots []string) Intel {
	if len(body) > 8<<20 {
		body = body[:8<<20]
	}
	text := string(body)
	var in Intel
	eps := map[string]bool{}
	for _, m := range endpointRE.FindAllStringSubmatch(text, 20000) {
		ep := strings.TrimSpace(m[1])
		if len(ep) < 2 || noiseRE.MatchString(ep) || strings.ContainsAny(ep, "{}$\\") || strings.Count(ep, " ") > 0 {
			continue
		}
		eps[ep] = true
		if len(eps) >= 3000 {
			break
		}
	}
	in.Endpoints = keys(eps)
	params := map[string]bool{}
	for _, rx := range paramPatterns {
		for _, m := range rx.FindAllStringSubmatch(text, 20000) {
			if p := strings.TrimSpace(m[1]); p != "" && len(params) < 2000 {
				params[p] = true
			}
		}
	}
	for ep := range eps { // query names embedded in endpoints
		if u, err := url.Parse(ep); err == nil {
			for k := range u.Query() {
				if k != "" && len(k) <= 40 {
					params[k] = true
				}
			}
		}
	}
	in.Params = keys(params)
	if m := sourceMapRE.FindStringSubmatch(text); m != nil && !strings.HasPrefix(m[1], "data:") {
		in.SourceMap = m[1]
	}
	cloud := map[string]bool{}
	low := strings.ToLower(text)
	for _, rx := range cloudREs {
		for _, m := range rx.FindAllString(low, 500) {
			cloud[m] = true
		}
	}
	in.CloudRefs = keys(cloud)
	hosts := map[string]bool{}
	for _, m := range hostRE.FindAllString(low, 20000) {
		m = strings.TrimSuffix(m, ".")
		for _, r := range roots {
			if m == r || strings.HasSuffix(m, "."+r) {
				hosts[m] = true
			}
		}
	}
	in.Hosts = keys(hosts)
	internal := map[string]bool{}
	for _, loc := range internalRE.FindAllStringIndex(text, 500) {
		if loc[0] > 0 {
			if c := text[loc[0]-1]; c == '.' || c == '-' || isAlnum(c) {
				continue // part of a longer hostname, e.g. x.127.0.0.1.nip.io
			}
		}
		if end := loc[1]; end < len(text) && text[end] == '.' && end+1 < len(text) && isAlnum(text[end+1]) {
			continue
		}
		internal[text[loc[0]:loc[1]]] = true
	}
	for _, m := range envHostRE.FindAllString(low, 500) {
		if !strings.HasSuffix(m, ".js") && !strings.HasSuffix(m, ".css") {
			internal[m] = true
		}
	}
	in.InternalRefs = keys(internal)
	ops := map[string]bool{}
	for _, m := range gqlRE.FindAllStringSubmatch(text, 2000) {
		ops[m[1]+" "+m[2]] = true
	}
	in.GraphQLOps = keys(ops)
	return in
}

// SourceMap is the subset of a v3 source map FunnelRecon reads.
type SourceMap struct {
	Sources        []string  `json:"sources"`
	SourcesContent []*string `json:"sourcesContent"`
}

// ParseSourceMap returns original source paths and any embedded contents.
func ParseSourceMap(body []byte) (SourceMap, error) {
	var m SourceMap
	err := json.Unmarshal(body, &m)
	return m, err
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

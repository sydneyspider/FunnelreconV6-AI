// Package robots parses robots.txt and sitemap XML into path/URL leads.
// Disallowed paths are often the most interesting ones for recon; they are
// recorded as leads and only crawled if they are plain, query-free paths.
// Program rules about robots.txt still apply: check them before crawling.
package robots

import (
	"bufio"
	"bytes"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Robots is the parsed content of one robots.txt.
type Robots struct {
	Paths    []string // Allow/Disallow paths with wildcards stripped at the first '*' or '$'
	Sitemaps []string
}

func Parse(body []byte) Robots {
	var r Robots
	paths, maps := map[string]bool{}, map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		switch key {
		case "allow", "disallow":
			if i := strings.IndexAny(val, "*$"); i >= 0 {
				val = val[:i]
			}
			if strings.HasPrefix(val, "/") && val != "/" && len(val) < 512 {
				paths[val] = true
			}
		case "sitemap":
			if strings.HasPrefix(val, "http") {
				maps[val] = true
			}
		}
	}
	r.Paths, r.Sitemaps = keys(paths), keys(maps)
	return r
}

var locRE = regexp.MustCompile(`(?is)<loc>\s*(.*?)\s*</loc>`)

// SitemapLocs extracts <loc> URLs (pages or nested sitemaps) up to max.
func SitemapLocs(body []byte, max int) []string {
	set := map[string]bool{}
	for _, m := range locRE.FindAllSubmatch(body, max) {
		raw := strings.ReplaceAll(string(m[1]), "&amp;", "&")
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			set[raw] = true
		}
	}
	return keys(set)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

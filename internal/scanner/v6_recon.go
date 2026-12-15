// v6 recon stages: multi-source enumeration, DNS brute force/permutations,
// fingerprinting probe, robots/sitemap leads, source maps, exposure and CORS
// checks. Every HTTP request uses the scoped client (scope + exclusions,
// public-IP guard, redirect checks, global limiter, bounded bodies).
package scanner

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"funnelrecon/internal/brute"
	"funnelrecon/internal/exposure"
	"funnelrecon/internal/fingerprint"
	"funnelrecon/internal/jsintel"
	"funnelrecon/internal/robots"
	"funnelrecon/internal/sources"
	"funnelrecon/internal/utils"
)

// EnumerateAll runs the original crt.sh + OTX enumeration for each wildcard
// root, then (unless disabled) the v6 passive providers. Every name is
// filtered through the scope, which includes out-of-scope exclusions.
func (c *Client) EnumerateAll(ctx context.Context, wildcardRoots, exact []string, maxHosts int, extra bool, emit func(string)) ([]string, map[string][]string, []string) {
	attribution := map[string]map[string]bool{}
	mark := func(h, src string) {
		host, err := utils.Host(strings.TrimPrefix(strings.TrimSpace(h), "*."))
		if err != nil || !c.Scope.Contains(host) {
			return
		}
		if attribution[host] == nil {
			attribution[host] = map[string]bool{}
		}
		attribution[host][src] = true
	}
	var warnings []string
	for _, h := range exact {
		mark(h, "scope")
	}
	for _, root := range wildcardRoots {
		mark(root, "scope")
		hosts, w := c.Enumerate(ctx, root, 1<<20)
		warnings = append(warnings, w...)
		for _, h := range hosts {
			mark(h, "crt.sh/OTX")
		}
		if !extra {
			continue
		}
		fetch := func(ctx context.Context, raw string) ([]byte, error) {
			b, _, _, err := c.Fetch(ctx, raw, true, 16<<20)
			return b, err
		}
		for _, r := range sources.Subdomains(ctx, root, maxHosts, fetch, sources.SubdomainProviders) {
			if r.Err != nil {
				warnings = append(warnings, fmt.Sprintf("%s for %s: %v", r.Source, root, r.Err))
				continue
			}
			before := len(attribution)
			for _, n := range r.Names {
				mark(n, r.Source)
			}
			if emit != nil {
				emit(fmt.Sprintf("Source %s (%s): %d names, %d new in-scope hosts", r.Source, root, len(r.Names), len(attribution)-before))
			}
		}
	}
	return capHosts(attribution, append(append([]string{}, exact...), wildcardRoots...), maxHosts, &warnings)
}

func capHosts(attribution map[string]map[string]bool, priority []string, maxHosts int, warnings *[]string) ([]string, map[string][]string, []string) {
	all := make([]string, 0, len(attribution))
	for h := range attribution {
		all = append(all, h)
	}
	sort.Strings(all)
	if len(all) > maxHosts {
		*warnings = append(*warnings, fmt.Sprintf("host cap: retained %d of %d hosts (raise -max-hosts)", maxHosts, len(all)))
		keep := map[string]bool{}
		out := []string{}
		for _, p := range priority {
			if h, err := utils.Host(p); err == nil && attribution[h] != nil && !keep[h] && len(out) < maxHosts {
				keep[h] = true
				out = append(out, h)
			}
		}
		// Prefer hosts confirmed by more sources, then alphabetical.
		sort.SliceStable(all, func(i, j int) bool { return len(attribution[all[i]]) > len(attribution[all[j]]) })
		for _, h := range all {
			if len(out) >= maxHosts {
				break
			}
			if !keep[h] {
				keep[h] = true
				out = append(out, h)
			}
		}
		all = out
		sort.Strings(all)
	}
	srcs := make(map[string][]string, len(all))
	for _, h := range all {
		for s := range attribution[h] {
			srcs[h] = append(srcs[h], s)
		}
		sort.Strings(srcs[h])
	}
	return all, srcs, *warnings
}

// DNSDiscovery runs the opt-in brute-force and permutation stages (DNS only).
func (c *Client) DNSDiscovery(ctx context.Context, cfg Config, roots, known []string, emit func(string)) (map[string]string, []string, int, int) {
	found := map[string]string{}
	var warnings []string
	var servers []string
	if cfg.Resolvers != "" {
		list, err := brute.ReadList(cfg.Resolvers, 1000)
		if err != nil {
			return found, []string{"resolvers: " + err.Error()}, 0, 0
		}
		servers = list
	}
	resolver := brute.NewResolver(servers, 5*time.Second)
	workers := cfg.Workers * 4
	if workers > 200 {
		workers = 200
	}
	bruteCount, permCount := 0, 0
	var words []string
	if cfg.BruteWordlist != "" {
		w, err := brute.ReadList(cfg.BruteWordlist, cfg.MaxBrute)
		if err != nil {
			warnings = append(warnings, "brute wordlist: "+err.Error())
		}
		words = w
	}
	have := map[string]bool{}
	for _, k := range known {
		have[k] = true
	}
	for _, root := range roots {
		wc := brute.DetectWildcard(ctx, resolver, root)
		if len(wc.IPs) > 0 && emit != nil {
			emit(fmt.Sprintf("Wildcard DNS detected for *.%s (%d IPs); matching answers are dropped", root, len(wc.IPs)))
		}
		if len(words) > 0 {
			names := filterScoped(c.Scope, brute.Candidates(words, root), have)
			res, filtered := brute.Resolve(ctx, resolver, names, workers, c.Wait, wc)
			for n := range res {
				found[n] = "dns-brute"
				have[n] = true
			}
			bruteCount += len(res)
			warnings = append(warnings, brute.Describe("DNS brute force *."+root, len(names), len(res), filtered))
		}
		if cfg.Permute {
			var rootKnown []string
			for h := range have {
				if strings.HasSuffix(h, "."+root) {
					rootKnown = append(rootKnown, h)
				}
			}
			sort.Strings(rootKnown)
			names := filterScoped(c.Scope, brute.Permutations(rootKnown, root, brute.DefaultPermutationWords, cfg.MaxPermutations), have)
			res, filtered := brute.Resolve(ctx, resolver, names, workers, c.Wait, wc)
			for n := range res {
				found[n] = "permutation"
				have[n] = true
			}
			permCount += len(res)
			warnings = append(warnings, brute.Describe("Permutations *."+root, len(names), len(res), filtered))
		}
	}
	return found, warnings, bruteCount, permCount
}

func filterScoped(scope utils.Scope, names []string, have map[string]bool) []string {
	out := names[:0]
	for _, n := range names {
		if !have[n] && scope.Contains(n) {
			out = append(out, n)
		}
	}
	return out
}

var iconLinkRE = regexp.MustCompile(`(?i)<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*>`)
var hrefRE = regexp.MustCompile(`(?i)href=["']([^"']+)["']`)

// ProbeProfile is Probe plus passive fingerprinting of the same response.
// With favicon=true it sends at most one extra in-scope GET for the icon.
func (c *Client) ProbeProfile(ctx context.Context, host string, favicon bool) (string, bool, *fingerprint.Profile) {
	if _, err := net.DefaultResolver.LookupHost(ctx, host); err != nil {
		return "", false, nil
	}
	for _, scheme := range []string{"https://", "http://"} {
		urlHost := host
		if strings.Contains(host, ":") {
			urlHost = "[" + host + "]"
		}
		raw := scheme + urlHost + "/"
		r, err := c.FetchFull(ctx, raw, 512<<10, nil)
		if err == nil || r.Status >= 200 && r.Status < 500 {
			p := fingerprint.Analyze(host, raw, r.Status, r.Header, r.Body)
			if favicon {
				c.addFavicon(ctx, raw, r.Body, &p)
			}
			return raw, true, &p
		}
	}
	return "", false, nil
}

func (c *Client) addFavicon(ctx context.Context, page string, body []byte, p *fingerprint.Profile) {
	iconURL := strings.TrimSuffix(page, "/") + "/favicon.ico"
	if tag := iconLinkRE.Find(body); tag != nil {
		if m := hrefRE.FindSubmatch(tag); m != nil {
			if base, err := url.Parse(page); err == nil {
				if ref, err := url.Parse(string(m[1])); err == nil && !strings.HasPrefix(string(m[1]), "data:") {
					iconURL = base.ResolveReference(ref).String()
				}
			}
		}
	}
	r, err := c.FetchFull(ctx, iconURL, 1<<20, nil)
	if err != nil || r.Status != 200 || len(r.Body) == 0 {
		return
	}
	h := fingerprint.FaviconHash(r.Body)
	p.FaviconMMH3 = &h
	p.ShodanQuery = fingerprint.ShodanQuery(h)
}

// RobotsLeads fetches robots.txt and up to 3 sitemaps per seed host.
func (c *Client) RobotsLeads(ctx context.Context, seeds []string, workers, maxPerHost int) ([]string, []string) {
	jobs := make(chan string)
	var mu sync.Mutex
	set := map[string]bool{}
	var warnings []string
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seed := range jobs {
				base := strings.TrimSuffix(seed, "/")
				var leads []string
				sitemaps := []string{base + "/sitemap.xml"}
				if r, err := c.FetchFull(ctx, base+"/robots.txt", 512<<10, nil); err == nil && r.Status == 200 {
					parsed := robots.Parse(r.Body)
					for _, p := range parsed.Paths {
						leads = append(leads, base+p)
					}
					sitemaps = append(sitemaps, parsed.Sitemaps...)
				}
				seen := map[string]bool{}
				for i := 0; i < len(sitemaps) && i < 4; i++ {
					sm := sitemaps[i]
					if seen[sm] || !c.Scope.ContainsURL(sm) {
						continue
					}
					seen[sm] = true
					r, err := c.FetchFull(ctx, sm, 4<<20, nil)
					if err != nil || r.Status != 200 {
						continue
					}
					for _, loc := range robots.SitemapLocs(r.Body, maxPerHost) {
						if strings.HasSuffix(strings.ToLower(loc), ".xml") && len(sitemaps) < 8 {
							sitemaps = append(sitemaps, loc) // nested sitemap index
							continue
						}
						leads = append(leads, loc)
					}
				}
				mu.Lock()
				for _, l := range leads {
					if len(set) < maxPerHost*len(seeds) {
						set[l] = true
					}
				}
				mu.Unlock()
			}
		}()
	}
	for _, s := range seeds {
		if ctx.Err() != nil {
			break
		}
		jobs <- s
	}
	close(jobs)
	wg.Wait()
	out := make([]string, 0, len(set))
	for l := range set {
		out = append(out, l)
	}
	sort.Strings(out)
	return out, warnings
}

// exposureFetch adapts the scoped client to the exposure package.
func (c *Client) exposureFetch(ctx context.Context, raw string, headers map[string]string) (exposure.Response, error) {
	r, err := c.FetchFull(ctx, raw, 256<<10, headers)
	return exposure.Response{Status: r.Status, Header: r.Header, Body: r.Body}, err
}

// SourceMapURL resolves a script's source map from its header or comment.
func SourceMapURL(script string, header string, intel jsintel.Intel) string {
	ref := header
	if ref == "" {
		ref = intel.SourceMap
	}
	if ref == "" {
		return ""
	}
	base, err := url.Parse(script)
	if err != nil {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return base.ResolveReference(r).String()
}

// FetchSourceMap downloads and summarizes one in-scope source map. It returns
// the concatenated embedded sources for (redacted) secret and intel analysis.
func (c *Client) FetchSourceMap(ctx context.Context, mapURL, script string, maxBody int64) (*SourceMapFinding, []byte, error) {
	r, err := c.FetchFull(ctx, mapURL, maxBody, nil)
	if err != nil {
		return nil, nil, err
	}
	m, err := jsintel.ParseSourceMap(r.Body)
	if err != nil || len(m.Sources) == 0 {
		return nil, nil, fmt.Errorf("not a source map")
	}
	f := &SourceMapFinding{URL: safeWatchURLString(mapURL), Script: safeWatchURLString(script), Sources: len(m.Sources)}
	for _, s := range m.Sources {
		if len(f.SamplePaths) >= 25 {
			break
		}
		if !strings.Contains(s, "node_modules") {
			f.SamplePaths = append(f.SamplePaths, s)
		}
	}
	var content []byte
	for _, sc := range m.SourcesContent {
		if sc != nil && *sc != "" {
			f.HasContent = true
			if len(content) < 16<<20 {
				content = append(content, *sc...)
				content = append(content, '\n')
			}
		}
	}
	return f, content, nil
}

// jsEndpointUsable keeps jsintel endpoints that are URL paths or absolute URLs
// (not "./module" imports) so they can be resolved against the script URL.
func jsEndpointUsable(ep string) bool {
	return strings.HasPrefix(ep, "/") || strings.HasPrefix(ep, "http://") || strings.HasPrefix(ep, "https://")
}

// BuildWordlists derives target-specific parameter and path wordlists.
func BuildWordlists(endpoints []string, forms []FormFinding, jsParams map[string]bool) ([]string, []string) {
	params, paths := map[string]bool{}, map[string]bool{}
	for p := range jsParams {
		params[p] = true
	}
	for _, f := range forms {
		for _, in := range f.Inputs {
			params[in.Name] = true
		}
	}
	for _, raw := range endpoints {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		for k := range u.Query() {
			params[k] = true
		}
		for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
			if seg != "" && len(seg) <= 64 && !looksVariable(seg) {
				paths[seg] = true
			}
		}
	}
	return sortedSet(params, 64), sortedSet(paths, 64)
}

var variableSeg = regexp.MustCompile(`^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{24,}|REDACTED)$`)

func looksVariable(seg string) bool { return variableSeg.MatchString(strings.ToLower(seg)) }

func sortedSet(m map[string]bool, maxLen int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" && len(k) <= maxLen && !strings.ContainsAny(k, " \t\n\"'<>") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func mergeSorted(dst []string, add map[string]bool) []string {
	set := map[string]bool{}
	for _, d := range dst {
		set[d] = true
	}
	for a := range add {
		set[a] = true
	}
	return sortedSet(set, 300)
}

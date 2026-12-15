// Original scan pipeline: scope -> enumerate -> probe -> crawl ->
// archives -> JS -> forms -> v4 text-secret pass -> dedup -> diff -> report.
// Add supplementary phases at marked hooks; retain original worker pools.
package scanner

import (
	"context"
	"fmt"
	"funnelrecon/internal/intelligence"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"funnelrecon/internal/exposure"
	"funnelrecon/internal/fingerprint"
	"funnelrecon/internal/jsanalyzer"
	"funnelrecon/internal/jsintel"
	"funnelrecon/internal/secretanalyzer"
	passive "funnelrecon/internal/sources"
	"funnelrecon/internal/utils"
)

// Progress receives a stage and its completed/total counters.
type Progress func(stage string, done, total int)

// Run coordinates the original phases with the optional additive passes.
// The shared client enforces scope, rate, redirects and response-size limits.
func Run(ctx context.Context, cfg Config, progress Progress) (Report, error) {
	report := Report{Tool: "FunnelRecon", Creator: "SydneySpider", ScannedAt: time.Now().UTC(), Candidates: []Candidate{}, JSFindings: []jsanalyzer.Secret{}, SecretFindings: []secretanalyzer.Finding{}, LiveHosts: []string{}, DiffEnabled: cfg.Diff, HostSources: map[string][]string{}, Findings: []Finding{}}
	if (cfg.Domain == "") == (cfg.List == "") {
		return report, fmt.Errorf("provide exactly one of -d or -l")
	}
	if cfg.MaxIntelHosts < 0 || cfg.MaxIntelHosts > 500 || cfg.MaxIntelIPs < 0 || cfg.MaxIntelIPs > 500 {
		return report, fmt.Errorf("intel limits must be within 0..500")
	}
	if cfg.Workers < 1 || cfg.Workers > 128 || cfg.RPS < 1 || cfg.RPS > 100 || cfg.MaxHosts < 1 || cfg.MaxURLs < 1 || cfg.MaxArchive < 0 || cfg.MaxJS < 0 || cfg.MaxFormPages < 0 || cfg.MaxFormPages > 1000 || cfg.MaxSecretResources < 0 || cfg.MaxSecretResources > 2000 || cfg.MaxDepth < 0 || cfg.MaxDepth > 5 || cfg.MaxBody < 1024 || cfg.Timeout <= 0 {
		return report, fmt.Errorf("invalid limits (workers 1..128; rps 1..100; depth 0..5)")
	}
	var roots []string
	var err error
	subdomains := cfg.Domain != ""
	var exact, wild []string
	if subdomains {
		h, e := utils.Host(cfg.Domain)
		if e != nil {
			return report, e
		}
		roots, exact = []string{h}, []string{h}
	} else {
		// v6: list files may contain "*.example.com" wildcard entries.
		entries, e := utils.ReadScopeFile(cfg.List)
		if e != nil {
			return report, e
		}
		exact, wild = entries.Exact, entries.Wildcards
		roots = append(append([]string{}, exact...), wild...)
	}
	var excludes []string
	if cfg.Exclude != "" {
		if excludes, err = utils.ReadExclusions(cfg.Exclude); err != nil {
			return report, fmt.Errorf("-exclude: %w", err)
		}
	}
	scope, err := utils.NewScopeFull(exact, wild, subdomains, excludes)
	if err != nil {
		return report, err
	}
	kept := roots[:0]
	for _, r := range roots {
		if scope.Contains(r) {
			kept = append(kept, r)
		}
	}
	if roots = kept; len(roots) == 0 {
		return report, fmt.Errorf("every scope root is excluded by -exclude")
	}
	report.Scope = scope.Describe()
	report.OutOfScope = scope.Exclusions()
	report.Version = Version
	if cfg.MaxBrute <= 0 {
		cfg.MaxBrute = 50000
	}
	if cfg.MaxPermutations <= 0 {
		cfg.MaxPermutations = 5000
	}
	if cfg.MaxExposureHosts <= 0 {
		cfg.MaxExposureHosts = 25
	}
	// One detector per run: process-local keyed fingerprints support safe dedup.
	detector, err := secretanalyzer.New()
	if err != nil {
		return report, fmt.Errorf("initialize redacted secret fingerprints: %w", err)
	}
	detector.Reveal = cfg.ShowSecrets
	client := NewClient(scope, cfg.RPS, cfg.Timeout, cfg.AllowPrivate, cfg.MaxBody)
	defer client.Close()
	client.UserAgent, client.ExtraHeaders = cfg.UserAgent, cfg.Headers
	emit := func(message string) {
		if cfg.Watcher && cfg.OnEvent != nil {
			cfg.OnEvent(message)
		}
	}
	if cfg.Watcher {
		client.OnEvent = emit
	}
	emit(fmt.Sprintf("Scope: %v; workers=%d rps=%d depth=%d", report.Scope, cfg.Workers, cfg.RPS, cfg.MaxDepth))
	hosts := roots
	wildRoots := scope.WildcardRoots()
	if len(wildRoots) > 0 {
		emit("Enumerating certificate transparency, OTX and v6 passive sources")
		if progress != nil {
			progress("Enumerate", 0, len(wildRoots))
		}
		hosts, report.HostSources, report.Warnings = client.EnumerateAll(ctx, wildRoots, exact, cfg.MaxHosts, !cfg.NoExtraSources, emit)
		if progress != nil {
			progress("Enumerate", len(wildRoots), len(wildRoots))
		}
		if cfg.BruteWordlist != "" || cfg.Permute {
			emit("DNS-only brute force / permutations (wildcard-filtered)")
			found, warnings, nb, np := client.DNSDiscovery(ctx, cfg, wildRoots, hosts, emit)
			report.Warnings = append(report.Warnings, warnings...)
			report.Statistics.BruteResolved, report.Statistics.PermutationsFound = nb, np
			for h, src := range found {
				hosts = append(hosts, h)
				report.HostSources[h] = append(report.HostSources[h], src)
			}
			sort.Strings(hosts)
		}
	}
	if len(hosts) > cfg.MaxHosts {
		report.Warnings = append(report.Warnings, fmt.Sprintf("host cap: retained %d of %d", cfg.MaxHosts, len(hosts)))
		hosts = hosts[:cfg.MaxHosts]
	}
	report.Statistics.DiscoveredHosts = len(hosts)
	report.Hosts = append([]string(nil), hosts...)
	if progress != nil {
		progress("Probe", 0, len(hosts))
	}
	type hostResult struct {
		host, seed string
		live       bool
		takeover   *TakeoverFinding
		profile    *fingerprint.Profile
	}
	hostJobs := make(chan string, cfg.Workers)
	hostResults := make(chan hostResult, cfg.Workers)
	var wg sync.WaitGroup
	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range hostJobs {
				seed, live, profile := client.ProbeProfile(ctx, host, cfg.Favicon)
				takeover := client.CheckTakeover(ctx, host, seed)
				hostResults <- hostResult{host: host, seed: seed, live: live, takeover: takeover, profile: profile}
			}
		}()
	}
	go func() {
		for _, host := range hosts {
			hostJobs <- host
		}
		close(hostJobs)
		wg.Wait()
		close(hostResults)
	}()
	seeds := []string{}
	completed := 0
	for r := range hostResults {
		completed++
		if r.takeover != nil {
			report.Takeovers = append(report.Takeovers, *r.takeover)
			emit("POTENTIAL TAKEOVER " + r.host + " -> " + r.takeover.CNAME + " (verify manually)")
		}
		emit(fmt.Sprintf("Host %s: reachable=%t", r.host, r.live))
		if r.live {
			report.LiveHosts = append(report.LiveHosts, r.host)
			seeds = append(seeds, r.seed)
			if r.profile != nil {
				report.Profiles = append(report.Profiles, *r.profile)
				emit(fmt.Sprintf("Fingerprint %s [%d] %q tech=%d cdn=%v waf=%v", r.host, r.profile.Status, r.profile.Title, len(r.profile.Tech), r.profile.CDN, r.profile.WAF))
			}
		}
		if progress != nil {
			progress("Probe", completed, len(hosts))
		}
	}
	sort.Strings(report.LiveHosts)
	sort.Slice(report.Profiles, func(i, j int) bool { return report.Profiles[i].Host < report.Profiles[j].Host })
	for _, p := range report.Profiles {
		report.Statistics.HighValueSurfaces += len(p.HighValue)
	}
	sort.Slice(report.Takeovers, func(i, j int) bool { return report.Takeovers[i].Host < report.Takeovers[j].Host })
	report.Statistics.TakeoverCandidates = len(report.Takeovers)
	sort.Strings(seeds)
	report.Statistics.LiveHosts = len(seeds)
	// Additive infrastructure phase after DNS/host discovery, before crawling.
	// Historical addresses are never used as HTTP crawl seeds. In particular,
	// a past DNS A record does not establish a current origin or ownership.
	if cfg.Intel {
		if cfg.MaxIntelHosts == 0 || cfg.MaxIntelIPs == 0 {
			return report, fmt.Errorf("-intel requires positive -max-intel-hosts and -max-intel-ips")
		}
		ports, parseErr := intelligence.ParsePorts(cfg.TCPPorts)
		if parseErr != nil {
			return report, fmt.Errorf("-ports: %w", parseErr)
		}
		emit("Infrastructure: current DNS, optional historical records and IP-level passive intelligence")
		if progress != nil {
			progress("Infrastructure", 0, 1)
		}
		info, infoErr := intelligence.Collect(ctx, append(append([]string{}, roots...), hosts...), intelligence.Config{
			Workers: cfg.Workers, MaxHosts: cfg.MaxIntelHosts, MaxIPs: cfg.MaxIntelIPs,
			TimeoutSeconds: max(1, int(cfg.Timeout.Seconds())), History: cfg.DNSHistory,
			HistoryKey: os.Getenv("SECURITYTRAILS_API_KEY"), InternetDB: cfg.InternetDB,
			KEVFile: cfg.KEVFile, VerifyTCP: cfg.VerifyPorts,
			VerifyIPsFile: cfg.VerifyIPFile, Ports: ports,
		}, intelligence.NetResolver{}, client.Fetch, client.Wait)
		if infoErr != nil {
			return report, fmt.Errorf("infrastructure enrichment: %w", infoErr)
		}
		report.Infrastructure = &info
		if cfg.Watcher {
			for index, record := range info.DNS {
				if index >= 100 {
					emit(fmt.Sprintf("Infrastructure DNS event cap: showing 100 of %d records; complete data in JSON/map", len(info.DNS)))
					break
				}
				emit(fmt.Sprintf("DNS %s %s -> %s (%s; first=%s last=%s)", record.Host, record.Type, record.Value, record.Status, record.FirstSeen, record.LastSeen))
			}
		}
		report.Statistics.InfraRecords = len(info.DNS)
		report.Statistics.InfraIPs = len(info.IPs)
		for _, ip := range info.IPs {
			report.Statistics.PassivePorts += len(ip.PassivePorts)
			report.Statistics.CVEReferences += len(ip.CVEs)
		}
		report.Warnings = append(report.Warnings, info.Warnings...)
		if progress != nil {
			progress("Infrastructure", 1, 1)
		}
		emit(fmt.Sprintf("Infrastructure complete: DNS=%d IPs=%d passive ports=%d IP-level CVE refs=%d", report.Statistics.InfraRecords, report.Statistics.InfraIPs, report.Statistics.PassivePorts, report.Statistics.CVEReferences))
	}
	if cfg.IntelOnly {
		sort.Strings(report.Warnings)
		return finalize(ctx, cfg, scope, report)
	}
	if len(seeds) == 0 {
		report.Warnings = append(report.Warnings, "No reachable scoped hosts; no active crawling performed")
		return finalize(ctx, cfg, scope, report)
	}
	// v6: robots.txt / sitemap leads (opt-in). Query-free paths become extra
	// crawl seeds; everything is attributed to "robots" in the endpoint list.
	robotsSeeds := map[string]bool{}
	if cfg.Robots {
		emit("Fetching robots.txt and sitemaps for path leads")
		leads, warnings := client.RobotsLeads(ctx, seeds, min(cfg.Workers, 8), 500)
		report.Warnings = append(report.Warnings, warnings...)
		for _, l := range leads {
			if n, ok := utils.NormalizeURL(l, scope); ok {
				report.RobotsLeads = append(report.RobotsLeads, n)
				if u, e := url.Parse(n); e == nil && u.RawQuery == "" && !IsStaticAsset(n) && len(robotsSeeds) < cfg.MaxURLs/4 {
					robotsSeeds[n] = true
				}
			}
		}
		sort.Strings(report.RobotsLeads)
		report.Statistics.RobotsLeads = len(report.RobotsLeads)
	}
	emit("Crawling scoped, query-free HTML pages")
	if progress != nil {
		progress("Crawl", 0, cfg.MaxURLs)
	}
	crawlSeeds := append([]string{}, seeds...)
	for s := range robotsSeeds {
		crawlSeeds = append(crawlSeeds, s)
	}
	sort.Strings(crawlSeeds[len(seeds):])
	crawled := client.Crawl(ctx, crawlSeeds, cfg.Workers, cfg.MaxDepth, cfg.MaxURLs, func(done, total int) {
		if progress != nil {
			progress("Crawl", done, cfg.MaxURLs)
		}
	})
	// Preserve discovery source attribution without exceeding the global URL cap.
	sources := map[string]map[string]bool{}
	add := func(raw, source string) bool {
		normal, ok := utils.NormalizeURL(raw, scope)
		if !ok {
			return false
		}
		if IsStaticAsset(normal) && !IsJS(normal) {
			return false
		}
		if existing, yes := sources[normal]; yes {
			existing[source] = true
			return false
		}
		if len(sources) >= cfg.MaxURLs {
			return false
		}
		sources[normal] = map[string]bool{source: true}
		emit("Discovered (" + source + "): " + safeWatchURLString(normal))
		return true
	}
	crawlURLs := make([]string, 0, len(crawled))
	for raw := range crawled {
		crawlURLs = append(crawlURLs, raw)
	}
	sort.Strings(crawlURLs)
	for _, raw := range crawlURLs {
		src := crawled[raw]
		if robotsSeeds[raw] && src == "live" {
			src = "robots"
		}
		add(raw, src)
	}
	for _, raw := range report.RobotsLeads {
		add(raw, "robots")
	}
	if !cfg.NoArchive && cfg.MaxArchive > 0 {
		emit("Querying Wayback and Common Crawl archives")
		index, err := client.LatestCommonCrawl(ctx)
		if err != nil {
			report.Warnings = append(report.Warnings, "Common Crawl index: "+err.Error())
		}
		if progress != nil {
			progress("Archives", 0, len(report.LiveHosts))
		}
		type archiveResult struct {
			host           string
			urls, warnings []string
		}
		jobs := make(chan string, cfg.Workers)
		results := make(chan archiveResult, cfg.Workers)
		var archiveWG sync.WaitGroup
		for i := 0; i < cfg.Workers; i++ {
			archiveWG.Add(1)
			go func() {
				defer archiveWG.Done()
				for host := range jobs {
					urls, warnings := client.Archive(ctx, host, index, cfg.MaxArchive)
					if !cfg.NoExtraSources {
						more, w := passive.URLs(ctx, host, cfg.MaxArchive, func(ctx context.Context, raw string) ([]byte, error) {
							b, _, _, err := client.Fetch(ctx, raw, true, 8<<20)
							return b, err
						})
						urls, warnings = append(urls, more...), append(warnings, w...)
					}
					results <- archiveResult{host: host, urls: urls, warnings: warnings}
				}
			}()
		}
		go func() {
			for _, h := range report.LiveHosts {
				jobs <- h
			}
			close(jobs)
			archiveWG.Wait()
			close(results)
		}()
		done := 0
		for r := range results {
			done++
			report.Warnings = append(report.Warnings, r.warnings...)
			sort.Strings(r.urls)
			for _, raw := range r.urls {
				add(raw, "archive")
			}
			if progress != nil {
				progress("Archives", done, len(report.LiveHosts))
			}
		}
	}
	jsURLs := []string{}
	for raw := range sources {
		if IsJS(raw) {
			jsURLs = append(jsURLs, raw)
		}
	}
	sort.Strings(jsURLs)
	if len(jsURLs) > cfg.MaxJS {
		report.Warnings = append(report.Warnings, fmt.Sprintf("JS cap: retained %d of %d files", cfg.MaxJS, len(jsURLs)))
		jsURLs = jsURLs[:cfg.MaxJS]
	}
	emit(fmt.Sprintf("Analyzing %d scoped JavaScript files", len(jsURLs)))
	if progress != nil {
		progress("JavaScript", 0, len(jsURLs))
	}
	type jsResult struct {
		source    string
		endpoints []string
		secrets   []secretanalyzer.Finding
		err       error
		intel     jsintel.Intel
		mapHeader string
	}
	intelRoots := append(scope.WildcardRoots(), scope.Hosts()...)
	jsJobs := make(chan string, cfg.Workers)
	jsResults := make(chan jsResult, cfg.Workers)
	var jsWG sync.WaitGroup
	for i := 0; i < cfg.Workers; i++ {
		jsWG.Add(1)
		go func() {
			defer jsWG.Done()
			for raw := range jsJobs {
				resp, err := client.FetchFull(ctx, raw, cfg.MaxBody, nil)
				if err != nil {
					jsResults <- jsResult{source: raw, err: err}
					continue
				}
				body, typ := resp.Body, resp.Header.Get("Content-Type")
				mapHeader := resp.Header.Get("SourceMap")
				if mapHeader == "" {
					mapHeader = resp.Header.Get("X-SourceMap")
				}
				intel := jsintel.Analyze(body, intelRoots)
				// Keep the original JS endpoint extractor; the new detector broadens
				// credential coverage without changing discovery behavior.
				endpoints, _ := jsanalyzer.Analyze(raw, body)
				var secrets []secretanalyzer.Finding
				if secretanalyzer.TextResource(typ, body) {
					secrets = detector.Detect(safeWatchURLString(raw), body)
				}
				jsResults <- jsResult{source: raw, endpoints: endpoints, secrets: secrets, intel: intel, mapHeader: mapHeader}
			}
		}()
	}
	go func() {
		for _, raw := range jsURLs {
			jsJobs <- raw
		}
		close(jsJobs)
		jsWG.Wait()
		close(jsResults)
	}()
	secretSet := map[string]bool{}
	jsParams := map[string]bool{}
	jsHosts, cloudRefs, internalRefs, gqlOps := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	sourceMaps := map[string]string{} // map URL -> script
	completed = 0
	for r := range jsResults {
		completed++
		if r.err == nil {
			report.Statistics.JSFiles++
			emit(fmt.Sprintf("JS inspected %s; routes=%d redacted-secret-indicators=%d", safeWatchURLString(r.source), len(r.endpoints), len(r.secrets)))
			base, _ := url.Parse(r.source)
			for _, ref := range r.endpoints {
				target, e := url.Parse(ref)
				if e != nil {
					continue
				}
				add(base.ResolveReference(target).String(), "javascript")
			}
			// v6 deep JS intelligence (offline; no extra requests).
			for _, ref := range r.intel.Endpoints {
				if !jsEndpointUsable(ref) {
					continue
				}
				if target, e := url.Parse(ref); e == nil {
					add(base.ResolveReference(target).String(), "javascript")
				}
			}
			for _, p := range r.intel.Params {
				jsParams[p] = true
			}
			for _, h := range r.intel.Hosts {
				jsHosts[h] = true
			}
			for _, c := range r.intel.CloudRefs {
				cloudRefs[c] = true
			}
			for _, c := range r.intel.InternalRefs {
				internalRefs[c] = true
			}
			for _, g := range r.intel.GraphQLOps {
				gqlOps[g] = true
			}
			if cfg.SourceMaps {
				if m := SourceMapURL(r.source, r.mapHeader, r.intel); m != "" && scope.ContainsURL(m) && len(sourceMaps) < max(cfg.MaxJS, 1) {
					sourceMaps[m] = r.source
				}
			}
			for _, s := range r.secrets {
				key := s.Source + s.Type + s.Fingerprint
				if !secretSet[key] {
					secretSet[key] = true
					// Preserve v3 JSON compatibility for JS-only finding consumers.
					report.JSFindings = append(report.JSFindings, jsanalyzer.Secret{Source: s.Source, Type: s.Type, Fingerprint: s.Fingerprint})
					report.SecretFindings = append(report.SecretFindings, s)
				}
			}
		} else {
			report.Warnings = append(report.Warnings, fmt.Sprintf("JS %s: %v", r.source, r.err))
		}
		if progress != nil {
			progress("JavaScript", completed, len(jsURLs))
		}
	}
	if len(sourceMaps) > 0 {
		emit(fmt.Sprintf("Fetching %d in-scope source maps", len(sourceMaps)))
		mapURLs := make([]string, 0, len(sourceMaps))
		for m := range sourceMaps {
			mapURLs = append(mapURLs, m)
		}
		sort.Strings(mapURLs)
		if progress != nil {
			progress("SourceMaps", 0, len(mapURLs))
		}
		for i, m := range mapURLs {
			if ctx.Err() != nil {
				break
			}
			finding, content, err := client.FetchSourceMap(ctx, m, sourceMaps[m], cfg.MaxBody)
			if progress != nil {
				progress("SourceMaps", i+1, len(mapURLs))
			}
			if err != nil {
				continue
			}
			report.SourceMaps = append(report.SourceMaps, *finding)
			if len(content) > 0 {
				for _, s := range detector.Detect(finding.URL, content) {
					key := s.Source + s.Type + s.Fingerprint
					if !secretSet[key] {
						secretSet[key] = true
						report.SecretFindings = append(report.SecretFindings, s)
					}
				}
				in := jsintel.Analyze(content, intelRoots)
				base, _ := url.Parse(sourceMaps[m])
				for _, ref := range in.Endpoints {
					if jsEndpointUsable(ref) {
						if t, e := url.Parse(ref); e == nil && base != nil {
							add(base.ResolveReference(t).String(), "sourcemap")
						}
					}
				}
				for _, p := range in.Params {
					jsParams[p] = true
				}
				for _, c := range in.InternalRefs {
					internalRefs[c] = true
				}
			}
		}
		report.Statistics.SourceMaps = len(report.SourceMaps)
	}
	known := map[string]bool{}
	for _, h := range report.Hosts {
		known[h] = true
	}
	for h := range jsHosts {
		if !known[h] && scope.Contains(h) {
			report.JSIntel.Hosts = append(report.JSIntel.Hosts, h)
		}
	}
	sort.Strings(report.JSIntel.Hosts)
	report.JSIntel.CloudRefs = mergeSorted(nil, cloudRefs)
	report.JSIntel.InternalRefs = mergeSorted(nil, internalRefs)
	report.JSIntel.GraphQLOps = mergeSorted(nil, gqlOps)
	report.Statistics.JSHosts = len(report.JSIntel.Hosts)
	report.Statistics.CloudRefs = len(report.JSIntel.CloudRefs)
	// Supplemental, bounded HTML form discovery. This leaves the original
	// crawl, passive sources and JS phases unchanged. No forms are submitted.
	if cfg.MaxFormPages > 0 {
		emit(fmt.Sprintf("Checking up to %d query-free HTML pages for form actions/input names", cfg.MaxFormPages))
		forms, warnings, inspected := client.DiscoverForms(ctx, sources, cfg.Workers, cfg.MaxFormPages, progress, emit)
		report.Forms = forms
		report.Warnings = append(report.Warnings, warnings...)
		report.Statistics.HTMLPagesInspected = inspected
		report.Statistics.Forms = len(forms)
		for _, f := range forms {
			add(f.Action, "form-action")
			if discovered := FormGETURL(f); discovered != "" {
				add(discovered, "form-get-inputs")
			}
		}
	}
	// Additive pass: inspect only previously observed, query-free public text
	// resources. The scoped HTTP client and its global rate limit are reused.
	// JS was analyzed in the original worker pool and is not downloaded again.
	if cfg.MaxSecretResources > 0 {
		emit(fmt.Sprintf("Inspecting up to %d observed HTML/JSON/config resources for redacted secret indicators", cfg.MaxSecretResources))
		found, warnings, inspected := client.DiscoverSecretResources(ctx, sources, cfg.Workers, cfg.MaxSecretResources, cfg.MaxBody, detector, progress, emit)
		report.SecretFindings = append(report.SecretFindings, found...)
		report.Warnings = append(report.Warnings, warnings...)
		report.Statistics.SecretResourcesInspected = inspected
	}
	// v6 opt-in exposure and CORS checks on live seed hosts only.
	if cfg.Exposures || cfg.CORS {
		bases := append([]string{}, seeds...)
		if len(bases) > cfg.MaxExposureHosts {
			report.Warnings = append(report.Warnings, fmt.Sprintf("exposure cap: checked %d of %d live hosts", cfg.MaxExposureHosts, len(bases)))
			bases = bases[:cfg.MaxExposureHosts]
		}
		if cfg.Exposures {
			emit(fmt.Sprintf("Curated exposure checks (%d paths) on %d hosts", len(exposure.Checks), len(bases)))
			if progress != nil {
				progress("Exposures", 0, len(bases))
			}
			found, warnings := exposure.Run(ctx, bases, min(cfg.Workers, 8), client.exposureFetch, emit)
			report.Exposures = found
			report.Warnings = append(report.Warnings, warnings...)
			report.Statistics.Exposures = len(found)
			if progress != nil {
				progress("Exposures", len(bases), len(bases))
			}
		}
		if cfg.CORS {
			emit("CORS origin-reflection probe on live hosts")
			for _, b := range bases {
				if ctx.Err() != nil {
					break
				}
				report.CORS = append(report.CORS, exposure.CheckCORS(ctx, b, client.exposureFetch)...)
			}
			report.Statistics.CORSFindings = len(report.CORS)
		}
	}
	jsFileList := append([]string{}, jsURLs...)
	// Analyze JS before excluding static resources from the final endpoint list.
	beforeFilter := len(sources)
	sources = ContextualDedup(sources)
	emit(fmt.Sprintf("Filtering/static and contextual dedup: %d -> %d endpoint structures", beforeFilter, len(sources)))
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	var fresh map[string]bool
	if cfg.Diff {
		report.NewEndpoints = []string{}
		path := cfg.DiffDB
		if path == "" {
			path = ".funnelrecon.sqlite"
		}
		var err error
		fresh, err = SaveNewEndpoints(ctx, path, DiffScopeKey(scope), sources)
		if err != nil {
			return report, fmt.Errorf("diff database: %w", err)
		}
		for raw := range fresh {
			report.NewEndpoints = append(report.NewEndpoints, raw)
		}
		sort.Strings(report.NewEndpoints)
		report.Statistics.NewEndpoints = len(report.NewEndpoints)
		emit(fmt.Sprintf("Diff: %d new endpoint structures", len(report.NewEndpoints)))
	}
	keys := make([]string, 0, len(sources))
	for raw := range sources {
		keys = append(keys, raw)
	}
	sort.Strings(keys)
	for _, raw := range keys {
		signals, tags, risk := ClassifyWithTags(raw)
		if risk == "API DISCOVERY" {
			report.Statistics.NakedAPIs++
		}
		if len(signals) == 0 || (cfg.Diff && !fresh[raw]) {
			continue
		}
		ss := make([]string, 0, len(sources[raw]))
		for s := range sources[raw] {
			ss = append(ss, s)
		}
		sort.Strings(ss)
		report.Candidates = append(report.Candidates, Candidate{URL: raw, Source: ss, Signals: signals, Tags: tags, Risk: risk, Status: "unverified name/path heuristic; not a confirmed vulnerability"})
	}
	// Diff keys representative URL structures, not literal value samples.
	// Match POST action signatures against the *new* structure set as well.
	freshSignatures := map[string]bool{}
	if cfg.Diff {
		for raw := range fresh {
			if sig, ok := EndpointSignature(raw); ok {
				freshSignatures[sig] = true
			}
		}
	}
	// POST form field names are hints only. Preserve the HTTP method: never
	// synthesize or send a GET request with POST-only field names.
	postSeen := map[string]bool{}
	for _, form := range report.Forms {
		if form.Method != "POST" {
			continue
		}
		if cfg.Diff {
			sig, ok := EndpointSignature(form.Action)
			if !ok || !freshSignatures[sig] {
				continue
			}
		}
		signals, tags := FormInputSignals(form.Inputs)
		if len(tags) == 0 {
			continue
		}
		inputNames := make([]string, 0, len(form.Inputs))
		for _, input := range form.Inputs {
			inputNames = append(inputNames, input.Name)
		}
		key := form.Action + "\x00" + strings.Join(inputNames, "\x00")
		if postSeen[key] {
			continue
		}
		postSeen[key] = true
		report.Candidates = append(report.Candidates, Candidate{
			URL: form.Action, Method: "POST", Source: []string{"html-form"},
			Signals: signals, Tags: tags, Risk: "FORM INPUT LEAD",
			Status: "unverified HTML input name; no form submission performed",
		})
	}
	sort.Slice(report.Candidates, func(i, j int) bool {
		if report.Candidates[i].URL == report.Candidates[j].URL {
			return report.Candidates[i].Method < report.Candidates[j].Method
		}
		return report.Candidates[i].URL < report.Candidates[j].URL
	})
	sort.Slice(report.SecretFindings, func(i, j int) bool {
		a, b := report.SecretFindings[i], report.SecretFindings[j]
		return a.Source+a.Type+a.Fingerprint < b.Source+b.Type+b.Fingerprint
	})
	sort.Slice(report.JSFindings, func(i, j int) bool {
		a, b := report.JSFindings[i], report.JSFindings[j]
		return a.Source+a.Type+a.Fingerprint < b.Source+b.Type+b.Fingerprint
	})
	sort.Strings(report.Warnings)
	report.Statistics.URLs = len(sources)
	report.Statistics.Candidates = len(report.Candidates)
	report.Statistics.SecretIndicators = len(report.SecretFindings)
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	report.Endpoints = keys
	for _, js := range jsFileList {
		report.JSFiles = append(report.JSFiles, safeWatchURLString(js))
	}
	report.ParamWordlist, report.PathWordlist = BuildWordlists(keys, report.Forms, jsParams)
	report.Statistics.Params = len(report.ParamWordlist)
	return finalize(ctx, cfg, scope, report)
}

// Version is the FunnelRecon release string.
const Version = "6.0.0"

// finalize records asset history (with -diff) and builds prioritized findings.
func finalize(ctx context.Context, cfg Config, scope utils.Scope, report Report) (Report, error) {
	BuildFindings(&report)
	if cfg.Diff {
		path := cfg.DiffDB
		if path == "" {
			path = ".funnelrecon.sqlite"
		}
		key := DiffScopeKey(scope)
		freshHosts, err := SaveNewAssets(ctx, path, key, "host", report.Hosts)
		if err != nil {
			return report, fmt.Errorf("diff database (hosts): %w", err)
		}
		fkeys := make([]string, 0, len(report.Findings))
		for _, f := range report.Findings {
			if f.Category != "parameter" { // endpoint diff already covers parameter leads
				fkeys = append(fkeys, f.Key)
			}
		}
		freshFindings, err := SaveNewAssets(ctx, path, key, "finding", fkeys)
		if err != nil {
			return report, fmt.Errorf("diff database (findings): %w", err)
		}
		report.NewHosts = setToSorted(freshHosts)
		report.NewFindings = setToSorted(freshFindings)
		report.Statistics.NewHosts, report.Statistics.NewFindings = len(report.NewHosts), len(report.NewFindings)
		BuildFindings(&report) // re-run to flag New
	}
	return report, ctx.Err()
}

func setToSorted(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Command funnelrecon owns CLI flags, terminal rendering, cancellation and exports.
// To add a flag: extend scanner.Config, register it here, validate in pipeline.Run,
// and document its traffic effects. Never print a raw matched credential.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"funnelrecon/internal/banner"
	"funnelrecon/internal/intelligence"
	"funnelrecon/internal/notify"
	reportpkg "funnelrecon/internal/report"
	"funnelrecon/internal/scanner"
	"funnelrecon/internal/secretanalyzer"
	"github.com/pterm/pterm"
)

// main connects CLI flags and terminal output to the scanner.Run pipeline.
func main() {
	cfg := scanner.Config{}
	flag.StringVar(&cfg.Domain, "d", "", "authorized root domain, includes subdomains")
	flag.StringVar(&cfg.List, "l", "", "file of exact authorized hosts (one per line)")
	flag.IntVar(&cfg.Workers, "workers", 12, "concurrent HTTP worker limit (1..128)")
	flag.IntVar(&cfg.RPS, "rps", 5, "global HTTP request rate per second (1..100)")
	flag.IntVar(&cfg.MaxHosts, "max-hosts", 50, "maximum enumerated hosts")
	flag.IntVar(&cfg.MaxURLs, "max-urls", 5000, "maximum unique discovered URLs")
	flag.IntVar(&cfg.MaxArchive, "max-archive", 100, "archive records per provider per host (0 disables)")
	flag.IntVar(&cfg.MaxJS, "max-js", 200, "maximum JavaScript files to analyze")
	flag.IntVar(&cfg.MaxFormPages, "max-form-pages", 50, "maximum query-free HTML pages to check for forms (0 disables; max 1000)")
	flag.IntVar(&cfg.MaxSecretResources, "max-secret-resources", 80, "additional observed, query-free text resources to inspect for redacted secret indicators (0 disables extra pass; JS still checked)")
	flag.IntVar(&cfg.MaxDepth, "depth", 2, "crawl depth (0..5)")
	flag.Int64Var(&cfg.MaxBody, "max-body", 8<<20, "maximum body bytes in memory per HTTP response")
	flag.DurationVar(&cfg.Timeout, "timeout", 12*time.Second, "per-request timeout")
	flag.BoolVar(&cfg.AllowPrivate, "allow-private", false, "permit private IPs (only for approved internal testing)")
	flag.BoolVar(&cfg.NoArchive, "no-archive", false, "disable historical archive lookups")
	flag.BoolVar(&cfg.Watcher, "watcher", false, "log every stage, HTTP request/status, discovery, and JS analysis (verbose)")
	flag.BoolVar(&cfg.Diff, "diff", false, "store endpoint structures in SQLite and show only unseen endpoints")
	flag.StringVar(&cfg.DiffDB, "diff-db", ".funnelrecon.sqlite", "SQLite history path for -diff")
	flag.StringVar(&cfg.Out, "o", "", "save candidate URLs to .txt or full report to .json")
	// Passive infrastructure enrichment does not automatically scan candidate origins.
	flag.BoolVar(&cfg.Intel, "intel", false, "collect bounded current DNS infrastructure observations")
	flag.BoolVar(&cfg.IntelOnly, "intel-only", false, "only run enumeration, host probe and infrastructure enrichment; skip crawl")
	flag.BoolVar(&cfg.DNSHistory, "dns-history", false, "query historical A/AAAA records (requires SECURITYTRAILS_API_KEY)")
	flag.BoolVar(&cfg.InternetDB, "internetdb", false, "opt-in passive IP-level ports, CPE and CVE references from Shodan")
	flag.StringVar(&cfg.KEVFile, "kev-file", "", "local CISA KEV JSON catalog to annotate IP-level CVE references")
	flag.IntVar(&cfg.MaxIntelHosts, "max-intel-hosts", 20, "maximum scoped hosts to enrich (1..500)")
	flag.IntVar(&cfg.MaxIntelIPs, "max-intel-ips", 30, "maximum public IPs to map (1..500)")
	flag.BoolVar(&cfg.VerifyPorts, "verify-ports", false, "opt-in bounded TCP connect checks; requires exact IP allowlist")
	flag.StringVar(&cfg.VerifyIPFile, "verify-ips", "", "file of explicitly authorized exact public IPs for -verify-ports")
	flag.StringVar(&cfg.TCPPorts, "ports", "80,443", "up to 16 comma-separated TCP ports when -verify-ports is enabled")
	flag.StringVar(&cfg.MapOut, "map", "", "export observed host/IP/CNAME relationships to Graphviz .dot file")
	// ---- v6 flags ----
	flag.StringVar(&cfg.Exclude, "exclude", "", "file of OUT-OF-SCOPE hosts / *.wildcards (always enforced)")
	flag.BoolVar(&cfg.NoExtraSources, "no-extra-sources", false, "disable v6 passive providers (CertSpotter, HackerTarget, Anubis, urlscan, Wayback, VT/SecurityTrails/Chaos with keys)")
	flag.StringVar(&cfg.BruteWordlist, "brute", "", "opt-in DNS-only subdomain brute force with this wordlist (wildcard-filtered)")
	flag.IntVar(&cfg.MaxBrute, "max-brute", 50000, "maximum wordlist entries per root for -brute")
	flag.BoolVar(&cfg.Permute, "permute", false, "opt-in DNS-only altdns-style permutations of discovered names")
	flag.IntVar(&cfg.MaxPermutations, "max-permutations", 5000, "maximum permutation names per root")
	flag.StringVar(&cfg.Resolvers, "resolvers", "", "file of DNS resolver IPs for -brute/-permute (default: system resolver)")
	flag.BoolVar(&cfg.Robots, "robots", false, "fetch robots.txt + sitemaps per live host for path leads")
	flag.BoolVar(&cfg.Favicon, "favicon", false, "fetch favicons and compute Shodan mmh3 pivot hashes")
	flag.BoolVar(&cfg.SourceMaps, "sourcemaps", false, "fetch in-scope JS source maps (original paths, routes, redacted secrets)")
	flag.BoolVar(&cfg.Exposures, "exposures", false, "opt-in curated exposure checks (.git, .env, actuator, swagger, debug...) on live hosts")
	flag.BoolVar(&cfg.CORS, "cors", false, "opt-in benign Origin-reflection CORS probe (1-2 GETs per live host)")
	flag.IntVar(&cfg.MaxExposureHosts, "max-exposure-hosts", 25, "maximum live hosts receiving -exposures/-cors checks")
	flag.StringVar(&cfg.UserAgent, "ua", "", "custom User-Agent for in-scope requests (many programs require one)")
	var headerFlags multiFlag
	flag.Var(&headerFlags, "H", "extra in-scope request header 'Name: value' (repeatable), e.g. -H 'X-Bug-Bounty: yourhandle'")
	profile := flag.String("profile", "", "preset: passive | standard | deep | all (explicit flags always win)")
	allCaps := flag.Bool("all", false, "turn on EVERY capability on the target (same as -profile all): deep crawl + all sources + permutations + source maps + exposures + CORS + secrets + infra + dns-history + internetdb. Add -brute <wordlist> and -kev-file for those extras. LOUD — authorized targets only")
	outDir := flag.String("outdir", "", "write every artifact (txt lists, report.json/.md/.html) into this directory")
	notifyURL := flag.String("notify", "", "https webhook (Discord/Slack/generic) for a run summary; or env FUNNELRECON_WEBHOOK")
	notifyMin := flag.String("notify-min", "medium", "minimum lead severity included in notifications")
	monitor := flag.Duration("monitor", 0, "re-run every interval (e.g. 6h) with -diff and notify on NEW hosts/findings; Ctrl+C stops")
	silent := flag.Bool("silent", false, "pipe mode: no banner/progress; print only candidate URLs (new endpoints with -diff)")
	top := flag.Int("top", 25, "prioritized leads to print in the terminal (0 hides)")
	aiTriage := flag.Bool("ai", false, "after the scan, send the (secret-free) recon summary to a free LLM for triage/next-step guidance (needs an API key, e.g. GROQ_API_KEY / GEMINI_API_KEY / MISTRAL_API_KEY)")
	aiProvider := flag.String("ai-provider", "auto", "LLM provider: auto | groq | gemini | mistral | cerebras | together | openrouter | openai | ollama")
	aiModel := flag.String("ai-model", "", "override the provider's default model")
	aiTask := flag.String("ai-task", "triage", "AI task: triage | plan | report | all (team mode: split tasks across your providers, in parallel)")
	aiAll := flag.Bool("ai-all", false, "query EVERY configured provider (second opinions) instead of first-success failover")
	aiLocal := flag.Bool("ai-local", false, "include a local Ollama endpoint (http://localhost:11434 or $OLLAMA_HOST)")
	aiCheck := flag.Bool("ai-check", false, "ping every configured AI provider (resolving a current model) and print OK/fail, then exit")
	aiChat := flag.Bool("ai-chat", false, "open an interactive AI chat in the terminal (uses your configured providers), then exit")
	aiContext := flag.String("ai-context", "", "load a file (e.g. out/target/report.json) as context for -ai-chat")
	flag.BoolVar(&cfg.ShowSecrets, "show-secrets", false, "print MASKED secret previews + exact source/line for reporting (full value is still never stored)")
	configPath := flag.String("config", "", "config file of default flags (default: ./funnelrecon.conf, then ~/.config/funnelrecon/config)")
	saveConfig := flag.Bool("save-config", false, "write the flags you passed on this command line to the config file, then exit")
	authorized := flag.Bool("authorized", false, "confirm permission to scan every host in the chosen scope")
	flag.Usage = printHelp
	flag.Parse()
	explicit := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if *saveConfig {
		if err := saveConfigFile(*configPath, explicit); err != nil {
			fmt.Fprintln(os.Stderr, "save-config:", err)
			os.Exit(1)
		}
		return
	}
	// Config-file defaults fill in any flag not given on the command line.
	// Command line always wins; config entries then count as "set" so a
	// -profile preset will not override them either.
	if cfgFile, path, err := loadConfigFile(*configPath); err != nil {
		fmt.Fprintln(os.Stderr, "config:", err)
		os.Exit(2)
	} else {
		for name, val := range cfgFile {
			if explicit[name] {
				continue
			}
			if err := flag.Set(name, val); err != nil {
				fmt.Fprintf(os.Stderr, "config %s: %v\n", filepath.Base(path), err)
				os.Exit(2)
			}
			explicit[name] = true
		}
	}
	if *allCaps && !explicit["profile"] {
		*profile = "all"
	}
	if err := applyProfile(*profile, &cfg, explicit); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if len(headerFlags) > 0 {
		cfg.Headers = map[string]string{}
		for _, hv := range headerFlags {
			name, value, ok := strings.Cut(hv, ":")
			name, value = strings.TrimSpace(name), strings.TrimSpace(value)
			if !ok || name == "" || strings.ContainsAny(name+value, "\r\n") {
				fmt.Fprintln(os.Stderr, "-H must look like 'Name: value'")
				os.Exit(2)
			}
			cfg.Headers[name] = value
		}
	}
	if *notifyURL == "" {
		*notifyURL = os.Getenv("FUNNELRECON_WEBHOOK")
	}
	if *aiCheck {
		runAICheck(context.Background(), aiOptions{provider: *aiProvider, model: *aiModel, local: *aiLocal})
		return
	}
	if *aiChat {
		chatCtx, chatStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer chatStop()
		runAIChat(chatCtx, aiOptions{provider: *aiProvider, model: *aiModel, local: *aiLocal}, *aiContext)
		return
	}
	if *monitor > 0 {
		if *monitor < 10*time.Minute {
			fmt.Fprintln(os.Stderr, "-monitor interval must be at least 10m")
			os.Exit(2)
		}
		cfg.Diff = true
	}
	if *silent {
		cfg.Watcher = false
		quiet = true
	}
	if cfg.IntelOnly || cfg.DNSHistory || cfg.InternetDB || cfg.VerifyPorts || cfg.MapOut != "" {
		cfg.Intel = true
	}
	if cfg.VerifyPorts && cfg.VerifyIPFile == "" {
		fmt.Fprintln(os.Stderr, "-verify-ports requires -verify-ips with explicitly authorized public IPs")
		os.Exit(2)
	}
	if cfg.MapOut != "" && (!strings.HasSuffix(strings.ToLower(cfg.MapOut), ".dot") || cfg.MapOut == cfg.Out) {
		fmt.Fprintln(os.Stderr, "-map must be a distinct .dot file")
		os.Exit(2)
	}
	if !*authorized {
		fmt.Fprintln(os.Stderr, "Specify -authorized only when you have permission for the entire target scope.")
		flag.Usage()
		os.Exit(2)
	}
	if (cfg.Domain == "") == (cfg.List == "") {
		flag.Usage()
		os.Exit(2)
	}
	if !*silent {
		banner.Print()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var logMu sync.Mutex
	cfg.OnEvent = func(message string) {
		logMu.Lock()
		defer logMu.Unlock()
		fmt.Println(pterm.FgLightCyan.Sprint("[WATCH] ") + message)
	}
	stage := ""
	lineOpen := false
	progress := func(next string, done, total int) {
		if *silent {
			return
		}
		if cfg.Watcher {
			cfg.OnEvent(fmt.Sprintf("%s %d/%d", next, done, total))
			return
		}
		if next != stage {
			if lineOpen {
				fmt.Println()
				lineOpen = false
			}
			stage = next
			pterm.Info.Println(next)
		}
		if total <= 0 {
			return
		}
		if next == "Crawl" {
			fmt.Printf("\r\033[2K%s", pterm.FgLightCyan.Sprint(fmt.Sprintf("Crawl: %d pages processed (limit %d)", done, total)))
		} else {
			width := 28
			filled := done * width / total
			if filled > width {
				filled = width
			}
			fmt.Printf("\r\033[2K%s", pterm.FgLightCyan.Sprint(fmt.Sprintf("%-11s [%s%s] %d/%d", next, strings.Repeat("█", filled), strings.Repeat("░", width-filled), done, total)))
		}
		lineOpen = true
	}
	for iteration := 1; ; iteration++ {
		if *monitor > 0 && !*silent {
			pterm.Info.Printf("Monitor iteration %d (%s)\n", iteration, time.Now().Format(time.RFC3339))
		}
		stage, lineOpen = "", false
		report, err := scanner.Run(ctx, cfg, progress)
		if lineOpen {
			fmt.Println()
		}
		if err != nil {
			pterm.Error.Println(err)
			if *monitor == 0 || ctx.Err() != nil {
				os.Exit(1)
			}
		} else {
			render(cfg, report, *silent, *top)
			writeOutputs(cfg, report, *outDir)
			if *aiTriage {
				runAITriage(ctx, report, aiOptions{
					provider: *aiProvider, model: *aiModel, task: *aiTask,
					all: *aiAll, local: *aiLocal, outDir: *outDir, silent: *silent,
				})
			}
			if *notifyURL != "" {
				if msg := notifyText(report, *notifyMin, cfg.Diff, iteration); msg != "" {
					if nerr := notify.Send(ctx, *notifyURL, msg); nerr != nil {
						pterm.Warning.Printf("notify failed: %v\n", nerr)
					}
				}
			}
		}
		if *monitor == 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(*monitor):
		}
	}
}

// render prints the terminal summary (original v5 output + v6 sections).
func render(cfg scanner.Config, report scanner.Report, silent bool, top int) {
	if silent {
		if cfg.Diff {
			for _, raw := range report.NewEndpoints {
				fmt.Println(raw)
			}
			return
		}
		seen := map[string]bool{}
		for _, c := range report.Candidates {
			if !seen[c.URL] {
				seen[c.URL] = true
				fmt.Println(c.URL)
			}
		}
		return
	}
	pterm.Println(pterm.FgLightCyan.Sprint(fmt.Sprintf("Live hosts: %d | endpoint structures: %d | JS: %d | candidates: %d | takeover indicators: %d | redacted secrets: %d | forms: %d | potential APIs: %d", report.Statistics.LiveHosts, report.Statistics.URLs, report.Statistics.JSFiles, report.Statistics.Candidates, report.Statistics.TakeoverCandidates, report.Statistics.SecretIndicators, report.Statistics.Forms, report.Statistics.NakedAPIs)))
	if cfg.Diff {
		pterm.Info.Printf("New endpoint structures: %d (SQLite: %s)\n", len(report.NewEndpoints), cfg.DiffDB)
		for _, raw := range report.NewEndpoints {
			pterm.Println(pterm.FgLightCyan.Sprint("[NEW] ") + raw)
		}
	}
	for _, candidate := range report.Candidates {
		color := pterm.FgLightYellow
		if candidate.Risk == "HIGH SIGNAL" {
			color = pterm.FgLightRed
		}
		prefix := color.Sprint("["+candidate.Risk+"] ") + colorSignatureTags(candidate.Tags) + " "
		if candidate.Method != "" {
			prefix += candidate.Method + " "
		}
		if cfg.Diff {
			prefix = "  " + prefix
		} // -diff printed new endpoints above.
		pterm.Println(prefix + scanner.HighlightParameters(candidate.URL, func(key string) string { return pterm.FgLightRed.Sprint(key) }))
		pterm.Println("  " + strings.Join(candidate.Signals, ", "))
	}
	if !cfg.Diff {
		for _, s := range report.SecretFindings {
			if s.Preview != "" {
				pterm.Warning.Printf("[SECRET INDICATOR] %s | %s:%d | preview %s | %s (MASKED; not validated)\n", s.Type, s.Source, s.Line, s.Preview, s.Confidence)
			} else {
				pterm.Warning.Printf("[SECRET INDICATOR: REDACTED] %s | %s:%d | fingerprint %s | %s (not validated)\n", s.Type, s.Source, s.Line, s.Fingerprint, s.Confidence)
			}
		}
	}
	if !cfg.Diff && len(report.SecretFindings) > 0 {
		// Category totals expose detection coverage without printing a value.
		for _, count := range secretanalyzer.CountByType(report.SecretFindings) {
			pterm.Info.Printf("Secret indicator category: %s = %d (unverified)\n", count.Type, count.Count)
		}
	}
	if !cfg.Diff {
		for _, t := range report.Takeovers {
			pterm.Warning.Printf("[POTENTIAL TAKEOVER - VERIFY] %s -> %s (%s): %s\n", t.Host, t.CNAME, t.Provider, t.Evidence)
		}
	}
	if report.Infrastructure != nil {
		i := report.Infrastructure
		pterm.Info.Printf("Infrastructure: DNS records=%d | public IP hypotheses=%d | passive port observations=%d | IP-level CVE references=%d\n", len(i.DNS), len(i.IPs), report.Statistics.PassivePorts, report.Statistics.CVEReferences)
		for _, p := range i.IPs {
			pterm.Println(pterm.FgLightCyan.Sprint("[INFRA - UNVERIFIED] ") + p.IP + " | " + p.Status + " | hosts: " + strings.Join(p.RelatedHosts, ","))
			if len(p.PassivePorts) > 0 {
				pterm.Info.Printf("  InternetDB passive ports: %v (third-party snapshot)\n", p.PassivePorts)
			}
			for _, cve := range p.CVEs {
				pterm.Warning.Printf("  [IP CVE REFERENCE, NOT VERIFIED] %s | KEV=%t\n", cve.ID, cve.KEV)
			}
		}
		for _, p := range i.VerifiedPorts {
			pterm.Info.Printf("TCP %s:%d: %s\n", p.IP, p.Port, p.Status)
		}
	}
	if len(report.Warnings) > 0 {
		pterm.Warning.Printf("%d source/request warnings (see JSON output for details)\n", len(report.Warnings))
	}
	renderV6(report, top)
}

// writeOutputs handles -map, -o (.txt/.json/.md/.html) and -outdir.
func writeOutputs(cfg scanner.Config, report scanner.Report, outDir string) {
	if cfg.MapOut != "" {
		if report.Infrastructure == nil {
			pterm.Error.Println("No infrastructure data to map")
			os.Exit(1)
		}
		if err := intelligence.ExportDOT(cfg.MapOut, *report.Infrastructure); err != nil {
			pterm.Error.Println(err)
			os.Exit(1)
		}
		infof("Wrote infrastructure map %s\n", cfg.MapOut)
	}
	if cfg.Out != "" {
		var err error
		switch strings.ToLower(filepath.Ext(cfg.Out)) {
		case ".md":
			err = reportpkg.WriteFile(cfg.Out, []byte(reportpkg.Markdown(report)))
		case ".html":
			var page []byte
			if page, err = reportpkg.HTML(report); err == nil {
				err = reportpkg.WriteFile(cfg.Out, page)
			}
		default:
			err = scanner.Export(cfg.Out, report)
		}
		if err != nil {
			pterm.Error.Println(err)
			os.Exit(1)
		}
		infof("Wrote %s\n", cfg.Out)
	}
	if outDir != "" {
		files, err := reportpkg.Artifacts(outDir, report)
		if err != nil {
			pterm.Error.Println(err)
			os.Exit(1)
		}
		infof("Wrote %d artifacts to %s (open report.html)\n", len(files), outDir)
	}
}

// Only terminal formatting is colored; JSON/TXT retain plain-text tags/URLs.
// colorSignatureTags colors category names in terminal only, not exported URLs.
func colorSignatureTags(tags []string) string {
	colored := make([]string, 0, len(tags))
	for _, tag := range tags {
		label := "[" + tag + "]"
		switch tag {
		case "SQLi":
			colored = append(colored, pterm.FgLightYellow.Sprint(label))
		case "SSRF", "Open Redirect":
			colored = append(colored, pterm.FgLightRed.Sprint(label))
		case "IDOR":
			colored = append(colored, pterm.FgLightMagenta.Sprint(label))
		case "XSS":
			colored = append(colored, pterm.FgLightCyan.Sprint(label))
		case "LFI/Path Traversal":
			colored = append(colored, pterm.FgLightYellow.Sprint(label))
		default:
			colored = append(colored, pterm.FgLightBlue.Sprint(label))
		}
	}
	return strings.Join(colored, " ")
}

// quiet routes informational output to stderr in -silent pipe mode.
var quiet bool

func infof(format string, a ...any) {
	if quiet {
		fmt.Fprintf(os.Stderr, format, a...)
		return
	}
	pterm.Info.Printf(format, a...)
}

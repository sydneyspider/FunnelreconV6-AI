// Colored, grouped -h output. Flag text comes from the registered flags, so
// descriptions stay in one place; this file only decides grouping and color.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"funnelrecon/internal/banner"
	"github.com/pterm/pterm"
)

// helpGroups lists every flag under a readable heading. Keep in sync when a
// new flag is added; an unlisted flag is still printed under "Other".
var helpGroups = []struct {
	title string
	flags []string
}{
	{"Scope (choose one of -d / -l; -authorized is required)", []string{"d", "l", "exclude", "authorized", "allow-private"}},
	{"Presets & config", []string{"all", "profile", "config", "save-config"}},
	{"Rate & limits (keep these LOW on live targets)", []string{"rps", "workers", "depth", "timeout", "max-hosts", "max-urls", "max-body"}},
	{"Subdomain & URL sources", []string{"no-extra-sources", "no-archive", "max-archive", "brute", "max-brute", "permute", "max-permutations", "resolvers"}},
	{"Content analysis", []string{"robots", "favicon", "sourcemaps", "max-js", "max-form-pages", "max-secret-resources"}},
	{"Active checks (opt-in — confirm scanning is allowed)", []string{"exposures", "cors", "max-exposure-hosts"}},
	{"Secrets", []string{"show-secrets"}},
	{"Infrastructure (opt-in)", []string{"intel", "intel-only", "dns-history", "internetdb", "kev-file", "map", "max-intel-hosts", "max-intel-ips", "verify-ports", "verify-ips", "ports"}},
	{"Identification", []string{"H", "ua"}},
	{"Output", []string{"outdir", "o", "top", "silent", "watcher"}},
	{"Monitoring & history", []string{"diff", "diff-db", "monitor", "notify", "notify-min"}},
	{"AI triage (optional, needs a free API key)", []string{"ai", "ai-check", "ai-chat", "ai-context", "ai-provider", "ai-model", "ai-task", "ai-all", "ai-local"}},
}

// printHelp renders the banner, usage lines and the grouped, colored flags.
func printHelp() {
	banner.Print()
	title := pterm.FgLightCyan.Sprint
	head := pterm.FgLightYellow.Sprint
	name := pterm.FgLightGreen.Sprint
	meta := pterm.FgGray.Sprint

	fmt.Fprintln(os.Stderr, title("FunnelRecon v6 by SydneySpider — scoped bug bounty reconnaissance"))
	fmt.Fprintln(os.Stderr, "Usage:")
	for _, u := range []string{
		"funnelrecon -d example.com -authorized -profile standard -outdir out/",
		"funnelrecon -l scope.txt -exclude oos.txt -authorized -profile deep",
		"funnelrecon -d example.com -all -brute words.txt -outdir out/   (everything on)",
		"funnelrecon -d example.com -authorized -monitor 6h -notify <webhook>",
	} {
		fmt.Fprintln(os.Stderr, "  "+name(u))
	}
	fmt.Fprintln(os.Stderr)

	shown := map[string]bool{}
	for _, g := range helpGroups {
		fmt.Fprintln(os.Stderr, head("▸ "+g.title))
		for _, fn := range g.flags {
			f := flag.Lookup(fn)
			if f == nil {
				continue
			}
			shown[fn] = true
			printFlag(f, name, meta)
		}
		fmt.Fprintln(os.Stderr)
	}
	// Any flag not placed in a group above still gets printed.
	var leftovers []*flag.Flag
	flag.VisitAll(func(f *flag.Flag) {
		if !shown[f.Name] {
			leftovers = append(leftovers, f)
		}
	})
	if len(leftovers) > 0 {
		fmt.Fprintln(os.Stderr, head("▸ Other"))
		for _, f := range leftovers {
			printFlag(f, name, meta)
		}
	}
	fmt.Fprintln(os.Stderr, meta("All findings are unverified leads. Only scan targets you are authorized to test."))
}

func printFlag(f *flag.Flag, name, meta func(a ...interface{}) string) {
	flagName := "-" + f.Name
	if !isBoolFlag(f.Name) {
		flagName += " <value>"
	}
	def := ""
	if d := f.DefValue; d != "" && d != "false" && d != "0" && d != "0s" {
		def = meta("  (default " + d + ")")
	}
	fmt.Fprintf(os.Stderr, "  %s%s\n", name(flagName), def)
	for _, line := range wrap(f.Usage, 86) {
		fmt.Fprintln(os.Stderr, "      "+meta(line))
	}
}

// wrap breaks a usage string into lines no longer than width (word-aware).
func wrap(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	line := words[0]
	for _, w := range words[1:] {
		if len(line)+1+len(w) > width {
			lines = append(lines, line)
			line = w
		} else {
			line += " " + w
		}
	}
	return append(lines, line)
}

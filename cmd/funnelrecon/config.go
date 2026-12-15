// Config-file support so common flags (authorized, rps, workers, headers,
// profile, outdir, identification headers...) can be set once instead of
// retyped. Format: one "name value" or "name = value" per line; '#'
// comments and blank lines ignored; names are flag names without the dash.
// Bare boolean names (e.g. "authorized") mean true.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// configCandidates is the search order when -config is not given.
func configCandidates() []string {
	paths := []string{"funnelrecon.conf"}
	if home, err := os.UserHomeDir(); err == nil {
		paths = append(paths, filepath.Join(home, ".funnelrecon.conf"), filepath.Join(home, ".config", "funnelrecon", "config"))
	}
	return paths
}

// boolFlags lists flags whose value may be omitted in the config file.
func isBoolFlag(name string) bool {
	var ok bool
	flag.VisitAll(func(f *flag.Flag) {
		if f.Name != name {
			return
		}
		if bf, is := f.Value.(interface{ IsBoolFlag() bool }); is && bf.IsBoolFlag() {
			ok = true
		}
	})
	return ok
}

func knownFlag(name string) bool {
	return flag.Lookup(name) != nil
}

// loadConfigFile returns name->value defaults and the file used (empty if none).
// An explicit -config path that does not exist is an error; the default search
// silently finds nothing.
func loadConfigFile(explicitPath string) (map[string]string, string, error) {
	path := explicitPath
	if path == "" {
		for _, c := range configCandidates() {
			if _, err := os.Stat(c); err == nil {
				path = c
				break
			}
		}
		if path == "" {
			return nil, "", nil
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, path, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		name, value := splitSetting(raw)
		name = strings.TrimLeft(name, "-")
		if !knownFlag(name) {
			return nil, path, fmt.Errorf("line %d: unknown flag %q", line, name)
		}
		if value == "" {
			if !isBoolFlag(name) {
				return nil, path, fmt.Errorf("line %d: flag %q needs a value", line, name)
			}
			value = "true"
		}
		out[name] = value
	}
	return out, path, sc.Err()
}

// splitSetting accepts "name value", "name=value" and "name = value".
func splitSetting(line string) (string, string) {
	if i := strings.IndexAny(line, "=\t "); i >= 0 {
		name := strings.TrimSpace(line[:i])
		rest := strings.TrimSpace(line[i+1:])
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
		return name, strings.Trim(rest, `"'`)
	}
	return line, ""
}

// saveConfigFile writes the flags set on the current command line to the
// config file (default ~/.config/funnelrecon/config), excluding -config,
// -save-config and the one-shot target flags, so later runs can omit them.
func saveConfigFile(explicitPath string, explicit map[string]bool) error {
	path := explicitPath
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		dir := filepath.Join(home, ".config", "funnelrecon")
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
		path = filepath.Join(dir, "config")
	}
	skip := map[string]bool{"config": true, "save-config": true, "d": true, "l": true, "o": true, "map": true, "monitor": true}
	var names []string
	for name := range explicit {
		if !skip[name] {
			names = append(names, name)
		}
	}
	sortStrings(names)
	var b strings.Builder
	b.WriteString("# FunnelRecon config — default flags applied when not given on the command line.\n")
	b.WriteString("# Edit freely: 'name value' per line, '#' for comments. Command line always wins.\n")
	for _, name := range names {
		f := flag.Lookup(name)
		if f == nil {
			continue
		}
		if isBoolFlag(name) {
			fmt.Fprintf(&b, "%s true\n", name)
		} else {
			fmt.Fprintf(&b, "%s %s\n", name, f.Value.String())
		}
	}
	if err := os.WriteFile(path, []byte(b.String()), 0600); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Saved defaults to %s (%d flags). Future runs can omit them.\n", path, len(names))
	return nil
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

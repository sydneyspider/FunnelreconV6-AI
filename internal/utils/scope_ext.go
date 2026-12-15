// v6 scope extensions: wildcard entries in host lists ("*.example.com") and
// program out-of-scope exclusions. Exclusions are checked FIRST by Contains,
// so an excluded host can never be fetched, crawled, probed or enumerated.
package utils

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

// ScopeEntries is the parsed content of a program scope file.
type ScopeEntries struct {
	Exact     []string // exact hosts only
	Wildcards []string // roots whose subdomains are in scope ("*.x" lines)
}

// ParseScopeLine converts a single scope/exclusion line. "*.example.com" and
// ".example.com" both mean "example.com and every subdomain".
func ParseScopeLine(line string) (host string, wildcard bool, err error) {
	line = strings.TrimSpace(line)
	if i := strings.IndexAny(line, " \t"); i >= 0 { // allow trailing comments
		line = line[:i]
	}
	switch {
	case strings.HasPrefix(line, "*."):
		line, wildcard = line[2:], true
	case strings.HasPrefix(line, "."):
		line, wildcard = line[1:], true
	}
	if strings.Contains(line, "*") {
		return "", false, errors.New("only leading '*.' wildcards are supported")
	}
	host, err = Host(line)
	return host, wildcard, err
}

// ReadScopeFile reads exact hosts and wildcard roots. Blank lines and '#'
// comments are ignored. Invalid lines abort the scan rather than guessing.
func ReadScopeFile(path string) (ScopeEntries, error) {
	var out ScopeEntries
	lines, err := readLines(path)
	if err != nil {
		return out, err
	}
	exact, wild := map[string]bool{}, map[string]bool{}
	for _, line := range lines {
		h, w, err := ParseScopeLine(line)
		if err != nil {
			return out, fmt.Errorf("invalid scope entry %q: %w", line, err)
		}
		if w {
			wild[h] = true
		} else {
			exact[h] = true
		}
	}
	out.Exact, out.Wildcards = sortedKeys(exact), sortedKeys(wild)
	if len(out.Exact)+len(out.Wildcards) == 0 {
		return out, errors.New("empty scope file")
	}
	return out, nil
}

// ReadExclusions reads out-of-scope hosts/wildcards in the same syntax.
func ReadExclusions(path string) ([]string, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, line := range lines {
		h, w, err := ParseScopeLine(line)
		if err != nil {
			return nil, fmt.Errorf("invalid exclusion %q: %w", line, err)
		}
		if w {
			h = "*." + h
		}
		set[h] = true
	}
	return sortedKeys(set), nil
}

// NewScopeFull builds a scope from exact hosts, wildcard roots and exclusions.
// subdomains keeps the legacy -d behavior for exact roots.
func NewScopeFull(exact, wildcards []string, subdomains bool, excludes []string) (Scope, error) {
	all := append(append([]string{}, exact...), wildcards...)
	if len(all) == 0 {
		return Scope{}, errors.New("empty scope")
	}
	var s Scope
	var err error
	if len(exact) > 0 {
		if s, err = NewScope(exact, subdomains); err != nil {
			return Scope{}, err
		}
	} else {
		s = Scope{Subdomains: subdomains}
	}
	ws := map[string]bool{}
	for _, w := range wildcards {
		h, err := Host(w)
		if err != nil {
			return Scope{}, err
		}
		ws[h] = true
	}
	s.wildcards = sortedKeys(ws)
	for _, e := range excludes {
		pat := strings.ToLower(strings.TrimSpace(e))
		if pat != "" {
			s.excludes = append(s.excludes, pat)
		}
	}
	sort.Strings(s.excludes)
	return s, nil
}

// Excluded reports whether host matches an out-of-scope pattern.
func (s Scope) Excluded(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	for _, pat := range s.excludes {
		if strings.HasPrefix(pat, "*.") {
			root := pat[2:]
			if host == root || strings.HasSuffix(host, "."+root) {
				return true
			}
		} else if host == pat {
			return true
		}
	}
	return false
}

// WildcardRoots returns every root whose subdomains may be enumerated.
func (s Scope) WildcardRoots() []string {
	set := map[string]bool{}
	if s.Subdomains {
		for _, r := range s.roots {
			set[r] = true
		}
	}
	for _, r := range s.wildcards {
		set[r] = true
	}
	return sortedKeys(set)
}

// Exclusions returns a copy of the exclusion patterns (for reports).
func (s Scope) Exclusions() []string { return append([]string(nil), s.excludes...) }

// Describe returns human-readable scope entries, wildcard roots as "*.root".
func (s Scope) Describe() []string {
	out := s.Hosts()
	for _, w := range s.wildcards {
		out = append(out, "*."+w)
	}
	sort.Strings(out)
	return out
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

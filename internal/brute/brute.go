// Package brute performs OPT-IN DNS-only subdomain discovery: wordlist
// brute-forcing and permutations of already-known names. It sends DNS
// queries only (no HTTP), honors a shared rate limiter, detects wildcard
// DNS, and returns names that the scanner still filters through the scope.
package brute

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Resolver is the minimal DNS interface used here.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// NewResolver returns the system resolver, or one that round-robins across
// the given resolver IPs ("1.1.1.1" or "1.1.1.1:53").
func NewResolver(servers []string, timeout time.Duration) Resolver {
	if len(servers) == 0 {
		return net.DefaultResolver
	}
	var mu sync.Mutex
	i := 0
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		mu.Lock()
		s := servers[i%len(servers)]
		i++
		mu.Unlock()
		if !strings.Contains(s, ":") {
			s += ":53"
		}
		d := net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, network, s)
	}}
}

// ReadList reads a newline list (wordlist or resolvers), skipping comments.
func ReadList(path string, max int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	set := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		w := strings.ToLower(strings.TrimSpace(sc.Text()))
		if w == "" || strings.HasPrefix(w, "#") || set[w] {
			continue
		}
		set[w] = true
		out = append(out, w)
		if max > 0 && len(out) >= max {
			break
		}
	}
	return out, sc.Err()
}

// Wildcard records the IPs returned for random labels under root.
type Wildcard struct{ IPs map[string]bool }

// DetectWildcard resolves 3 random labels. A non-empty set means wildcard DNS.
func DetectWildcard(ctx context.Context, r Resolver, root string) Wildcard {
	w := Wildcard{IPs: map[string]bool{}}
	for i := 0; i < 3; i++ {
		var b [8]byte
		_, _ = rand.Read(b[:])
		if ips, err := r.LookupHost(ctx, hex.EncodeToString(b[:])+"."+root); err == nil {
			for _, ip := range ips {
				w.IPs[ip] = true
			}
		}
	}
	return w
}

// Filtered is true when every resolved IP is a wildcard IP.
func (w Wildcard) Filtered(ips []string) bool {
	if len(w.IPs) == 0 {
		return false
	}
	for _, ip := range ips {
		if !w.IPs[ip] {
			return false
		}
	}
	return true
}

// Candidates builds "<word>.<root>" names.
func Candidates(words []string, root string) []string {
	out := make([]string, 0, len(words))
	for _, w := range words {
		w = strings.Trim(w, ".")
		if w != "" && !strings.ContainsAny(w, " /*") {
			out = append(out, w+"."+root)
		}
	}
	return out
}

// DefaultPermutationWords are environment/infra tokens used by altdns-style tools.
var DefaultPermutationWords = []string{"dev", "stage", "staging", "qa", "uat", "test", "prod", "preprod", "api", "admin", "internal", "beta", "old", "new", "v2", "backup", "demo", "sandbox", "1", "2"}

// Permutations derives altdns-style variants of known in-scope hosts, e.g.
// api.example.com -> api-dev.example.com, dev-api.example.com, dev.api.example.com, api2.example.com.
func Permutations(known []string, root string, words []string, max int) []string {
	set := map[string]bool{}
	have := map[string]bool{}
	for _, k := range known {
		have[k] = true
	}
	add := func(n string) {
		if !have[n] && len(set) < max {
			set[n] = true
		}
	}
	for _, host := range known {
		if host == root || !strings.HasSuffix(host, "."+root) {
			continue
		}
		label := strings.TrimSuffix(host, "."+root)
		first, rest, _ := strings.Cut(label, ".")
		suffix := root
		if rest != "" {
			suffix = rest + "." + root
		}
		for _, w := range words {
			if len(w) <= 1 {
				add(first + w + "." + suffix)
				continue
			}
			add(first + "-" + w + "." + suffix)
			add(w + "-" + first + "." + suffix)
			add(w + "." + label + "." + root)
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Resolve resolves candidates concurrently. wait gates each query on the shared limiter.
func Resolve(ctx context.Context, r Resolver, names []string, workers int, wait func(context.Context) error, wc Wildcard) (map[string][]string, int) {
	if workers < 1 {
		workers = 1
	}
	jobs := make(chan string)
	var mu sync.Mutex
	found := map[string][]string{}
	filtered := 0
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range jobs {
				if wait != nil && wait(ctx) != nil {
					continue
				}
				ips, err := r.LookupHost(ctx, n)
				if err != nil || len(ips) == 0 {
					continue
				}
				mu.Lock()
				if wc.Filtered(ips) {
					filtered++
				} else {
					found[n] = ips
				}
				mu.Unlock()
			}
		}()
	}
	for _, n := range names {
		if ctx.Err() != nil {
			break
		}
		jobs <- n
	}
	close(jobs)
	wg.Wait()
	return found, filtered
}

// Describe summarizes a run for warnings/watch output.
func Describe(kind string, tried, found, filtered int) string {
	return fmt.Sprintf("%s: tried %d names, resolved %d new, %d dropped as wildcard", kind, tried, found, filtered)
}

package brute

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeResolver map[string][]string

func (f fakeResolver) LookupHost(ctx context.Context, h string) ([]string, error) {
	if ips, ok := f[h]; ok {
		return ips, nil
	}
	if strings.HasSuffix(h, ".wild.com") {
		return []string{"9.9.9.9"}, nil
	}
	return nil, errors.New("nxdomain")
}

func TestResolveAndWildcard(t *testing.T) {
	r := fakeResolver{"dev.example.com": {"1.1.1.1"}, "real.wild.com": {"2.2.2.2"}}
	if len(DetectWildcard(context.Background(), r, "example.com").IPs) != 0 {
		t.Fatal("false wildcard")
	}
	found, _ := Resolve(context.Background(), r, Candidates([]string{"dev", "nope"}, "example.com"), 2, nil, Wildcard{})
	if len(found) != 1 {
		t.Fatal(found)
	}
	wc := DetectWildcard(context.Background(), r, "wild.com")
	found, filtered := Resolve(context.Background(), r, []string{"a.wild.com", "real.wild.com"}, 2, nil, wc)
	if len(found) != 1 || filtered != 1 || found["real.wild.com"] == nil {
		t.Fatal(found, filtered)
	}
}

func TestPermutations(t *testing.T) {
	p := Permutations([]string{"api.example.com", "example.com"}, "example.com", []string{"dev", "2"}, 100)
	want := []string{"api-dev.example.com", "dev-api.example.com", "dev.api.example.com", "api2.example.com"}
	got := strings.Join(p, ",")
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s in %s", w, got)
		}
	}
}

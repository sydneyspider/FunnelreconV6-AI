package sources

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParsers(t *testing.T) {
	cs, _ := ParseCertSpotter("", []byte(`[{"dns_names":["a.example.com","*.b.example.com"]}]`))
	if len(cs) != 2 {
		t.Fatal(cs)
	}
	ht, _ := ParseHackerTarget("", []byte("api.example.com,1.2.3.4\nwww.example.com,5.6.7.8\n"))
	if len(ht) != 2 || ht[0] != "api.example.com" {
		t.Fatal(ht)
	}
	if _, err := ParseHackerTarget("", []byte("API count exceeded - Increase Quota")); err == nil {
		t.Fatal("quota error must be surfaced")
	}
	pl, _ := ParsePrefixList("example.com", []byte(`{"subdomains":["www","dev.api","x.example.com"]}`))
	if strings.Join(pl, ",") != "www.example.com,dev.api.example.com,x.example.com" {
		t.Fatal(pl)
	}
	wb, _ := ParseURLLinesHosts("", []byte("https://a.example.com/x?y=1\nb.example.com:80/\n"))
	if len(wb) != 2 || wb[1] != "b.example.com" {
		t.Fatal(wb)
	}
	us, _ := ParseURLScanURLs([]byte(`{"results":[{"page":{"url":"https://a.example.com/p"},"task":{"url":"https://a.example.com/t"}}]}`))
	if len(us) != 2 {
		t.Fatal(us)
	}
	vt, _ := ParseVirusTotal("", []byte(`{"data":[{"id":"v.example.com"}]}`))
	if vt[0] != "v.example.com" {
		t.Fatal(vt)
	}
}

func TestSubdomainsSkipsKeyedProvidersAndReportsErrors(t *testing.T) {
	t.Setenv("VIRUSTOTAL_API_KEY", "")
	t.Setenv("SECURITYTRAILS_API_KEY", "")
	t.Setenv("CHAOS_API_KEY", "")
	var calls int32
	fetch := func(ctx context.Context, raw string) ([]byte, error) {
		atomic.AddInt32(&calls, 1)
		if strings.Contains(raw, "jldc.me") {
			return []byte(`["x.example.com"]`), nil
		}
		return nil, errors.New("offline")
	}
	res := Subdomains(context.Background(), "example.com", 100, fetch, SubdomainProviders)
	if calls != 5 || len(res) != 5 {
		t.Fatalf("expected 5 unkeyed providers, got calls=%d results=%d", calls, len(res))
	}
	ok := false
	for _, r := range res {
		if r.Source == "Anubis" && r.Err == nil && r.Names[0] == "x.example.com" {
			ok = true
		}
	}
	if !ok {
		t.Fatal("anubis result missing")
	}
}

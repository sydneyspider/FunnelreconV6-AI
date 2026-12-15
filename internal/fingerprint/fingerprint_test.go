package fingerprint

import (
	"net/http"
	"testing"
)

func TestMMH3Vectors(t *testing.T) {
	for in, want := range map[string]int32{"": 0, "hello": 613153351, "foo": -156908512} {
		if got := MMH3([]byte(in)); got != want {
			t.Errorf("mmh3(%q)=%d want %d", in, got, want)
		}
	}
	// Python: mmh3.hash(base64.encodebytes(b"abc")) where encodebytes(b"abc") == b"YWJj\n"
	if FaviconHash([]byte("abc")) != MMH3([]byte("YWJj\n")) {
		t.Fatal("favicon base64 framing differs from python encodebytes")
	}
}

func TestAnalyze(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx/1.18.0")
	h.Set("X-Powered-By", "PHP/7.4.3")
	h.Set("CF-RAY", "abc")
	h.Add("Set-Cookie", "PHPSESSID=x; path=/")
	h.Add("Set-Cookie", "grafana_session=y; Path=/; HttpOnly")
	h.Set("Access-Control-Allow-Origin", "null")
	h.Set("Access-Control-Allow-Credentials", "true")
	body := []byte(`<html><head><title> Grafana &amp; Co </title></head><script src="/wp-content/x.js"></script></html>`)
	p := Analyze("x.example.com", "https://x.example.com/", 200, h, body)
	if p.Title != "Grafana & Co" {
		t.Fatalf("title %q", p.Title)
	}
	names := map[string]string{}
	for _, tc := range p.Tech {
		names[tc.Name] = tc.Version
	}
	if names["nginx"] != "1.18.0" || names["PHP"] != "7.4.3" {
		t.Fatalf("versions %v", names)
	}
	for _, n := range []string{"Cloudflare", "WordPress", "Grafana"} {
		if _, ok := names[n]; !ok {
			t.Errorf("missing %s in %v", n, names)
		}
	}
	if len(p.CDN) != 1 || len(p.HighValue) != 1 {
		t.Fatalf("cdn=%v hv=%v", p.CDN, p.HighValue)
	}
	ids := map[string]bool{}
	for _, i := range p.Issues {
		ids[i.ID] = true
	}
	for _, want := range []string{"missing-hsts", "cors-null-origin-credentials", "version-disclosure", "cookie-flags"} {
		if !ids[want] {
			t.Errorf("missing issue %s in %v", want, p.Issues)
		}
	}
}

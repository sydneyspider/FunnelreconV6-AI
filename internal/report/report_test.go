package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"funnelrecon/internal/fingerprint"
	"funnelrecon/internal/scanner"
)

func sample() scanner.Report {
	r := scanner.Report{Version: "6.0.0", ScannedAt: time.Now(), Scope: []string{"example.com"},
		Hosts:     []string{"a.example.com", "example.com"},
		Profiles:  []fingerprint.Profile{{Host: "a.example.com", URL: "https://a.example.com/", Status: 200, Title: "<script>alert(1)</script>", HighValue: []string{"Jenkins"}}},
		Endpoints: []string{"https://a.example.com/api/v1/users?id=1"}, ParamWordlist: []string{"id"},
		Candidates: []scanner.Candidate{{URL: "https://a.example.com/api/v1/users?id=1", Tags: []string{"SQLi"}, Risk: "HIGH SIGNAL"}},
		Takeovers:  []scanner.TakeoverFinding{{Host: "old.example.com", CNAME: "x.herokuapp.com", Provider: "Heroku"}},
	}
	scanner.BuildFindings(&r)
	return r
}

func TestRenderers(t *testing.T) {
	r := sample()
	if r.Findings[0].Category != "takeover" {
		t.Fatalf("takeover should rank first: %+v", r.Findings[0])
	}
	if !strings.Contains(Markdown(r), "Potential subdomain takeover") {
		t.Fatal("markdown missing finding")
	}
	h, err := HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(h), "<script>alert(1)") {
		t.Fatal("HTML not escaped")
	}
	dir := t.TempDir()
	files, err := Artifacts(filepath.Join(dir, "out"), r)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 6 {
		t.Fatal(files)
	}
	st, _ := os.Stat(filepath.Join(dir, "out", "report.html"))
	if st.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "out", "nuclei-targets.txt"))
	if strings.TrimSpace(string(b)) != "https://a.example.com" {
		t.Fatal(string(b))
	}
}

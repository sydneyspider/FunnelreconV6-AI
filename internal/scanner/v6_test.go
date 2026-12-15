package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"funnelrecon/internal/exposure"
	"funnelrecon/internal/jsintel"
	"funnelrecon/internal/utils"
)

func v6Server(t *testing.T) (*httptest.Server, *Client) {
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("User-agent: *\nDisallow: /internal-admin/\nSitemap: http://" + r.Host + "/sm.xml\n"))
	})
	mux.HandleFunc("/sm.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<urlset><url><loc>http://" + r.Host + "/pricing</loc></url></urlset>"))
	})
	mux.HandleFunc("/sitemap.xml", http.NotFound)
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ref: refs/heads/main\n")) })
	mux.HandleFunc("/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"version":3,"sources":["webpack:///src/api/admin.ts"],"sourcesContent":["fetch('/api/admin/export?tenant_id=1')"]}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Bug-Bounty") != "tester" {
			t.Errorf("identification header missing on %s", r.URL.Path)
		}
		if o := r.Header.Get("Origin"); o != "" && o != "null" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><title>home</title>not found shell</html>"))
	})
	srv := httptest.NewServer(mux)
	scope, _ := utils.NewScope([]string{"127.0.0.1"}, false)
	c := NewClient(scope, 100, 3*time.Second, true, 1<<20)
	c.ExtraHeaders = map[string]string{"X-Bug-Bounty": "tester"}
	return srv, c
}

func TestV6ClientStages(t *testing.T) {
	srv, c := v6Server(t)
	defer srv.Close()
	defer c.Close()
	ctx := context.Background()
	leads, _ := c.RobotsLeads(ctx, []string{srv.URL + "/"}, 2, 100)
	joined := strings.Join(leads, " ")
	if !strings.Contains(joined, "/internal-admin/") || !strings.Contains(joined, "/pricing") {
		t.Fatalf("robots leads %v", leads)
	}
	fs, _ := exposure.Run(ctx, []string{srv.URL + "/"}, 2, c.exposureFetch, nil)
	if len(fs) != 1 || fs[0].ID != "git-head" {
		t.Fatalf("exposures %+v", fs)
	}
	cors := exposure.CheckCORS(ctx, srv.URL, c.exposureFetch)
	if len(cors) != 1 || cors[0].Severity != "high" {
		t.Fatalf("cors %+v", cors)
	}
	mapURL := SourceMapURL(srv.URL+"/static/app.js", "", jsintel.Intel{SourceMap: "../app.js.map"})
	f, content, err := c.FetchSourceMap(ctx, mapURL, srv.URL+"/static/app.js", 1<<20)
	if err != nil || f.Sources != 1 || !f.HasContent || !strings.Contains(string(content), "tenant_id") {
		t.Fatalf("sourcemap %+v %v", f, err)
	}
	// Exclusions are enforced at the client boundary.
	ex, _ := utils.NewScopeFull([]string{"127.0.0.1"}, nil, false, []string{"127.0.0.1"})
	blocked := NewClient(ex, 100, time.Second, true, 1<<20)
	defer blocked.Close()
	if _, err := blocked.FetchFull(ctx, srv.URL+"/", 1024, nil); err == nil {
		t.Fatal("excluded host fetched")
	}
}

func TestBuildFindingsAndWordlists(t *testing.T) {
	params, paths := BuildWordlists([]string{"https://a.example.com/api/v2/users/12345?user_id=1&sort=a"}, nil, map[string]bool{"redirect_uri": true})
	if strings.Join(params, ",") != "redirect_uri,sort,user_id" {
		t.Fatal(params)
	}
	if strings.Join(paths, ",") != "api,users,v2" {
		t.Fatal(paths)
	}
	r := Report{Hosts: []string{"a"}, Exposures: []exposure.Finding{{Host: "a", URL: "https://a/.env", Title: "Exposed .env file", Severity: "high"}},
		Candidates: []Candidate{{URL: "https://a/x?id=1", Tags: []string{"SQLi"}, Risk: "HIGH SIGNAL"}}}
	BuildFindings(&r)
	if len(r.Findings) != 2 || r.Findings[0].Severity != "high" || r.HostScores[0].Host != "a" {
		t.Fatalf("%+v %+v", r.Findings, r.HostScores)
	}
}

func TestAssetDiff(t *testing.T) {
	db := t.TempDir() + "/h.sqlite"
	first, err := SaveNewAssets(context.Background(), db, "s", "host", []string{"a", "b"})
	if err != nil || len(first) != 2 {
		t.Fatal(first, err)
	}
	second, _ := SaveNewAssets(context.Background(), db, "s", "host", []string{"a", "b", "c"})
	if len(second) != 1 || !second["c"] {
		t.Fatal(second)
	}
}

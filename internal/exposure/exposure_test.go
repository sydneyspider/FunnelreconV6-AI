package exposure

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestRunWithSoftNotFound(t *testing.T) {
	catchAll := []byte("<!doctype html><html>app shell swagger-ui</html>")
	fetch := func(ctx context.Context, u string, h map[string]string) (Response, error) {
		switch {
		case strings.HasSuffix(u, "/.git/HEAD"):
			return Response{Status: 200, Header: http.Header{}, Body: []byte("ref: refs/heads/main\n")}, nil
		case strings.HasSuffix(u, "/.env"):
			return Response{Status: 200, Header: http.Header{}, Body: []byte("DB_PASSWORD=hunter2\nAPP_KEY=x\n")}, nil
		case strings.HasSuffix(u, "/actuator/env"):
			return Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte(`<html>"propertySources"</html>`)}, nil
		}
		return Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: catchAll}, nil
	}
	fs, _ := Run(context.Background(), []string{"https://a.example.com/"}, 2, fetch, nil)
	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.ID] = true
		if strings.Contains(f.Evidence, "hunter2") {
			t.Fatal("contents leaked")
		}
	}
	if !ids["git-head"] || !ids["env-file"] {
		t.Fatalf("expected git-head and env-file: %v", fs)
	}
	if ids["swagger-ui"] || ids["actuator-env"] {
		t.Fatalf("catch-all / html false positive: %v", fs)
	}
}

func TestCORSReflection(t *testing.T) {
	fetch := func(ctx context.Context, u string, h map[string]string) (Response, error) {
		hd := http.Header{}
		if o := h["Origin"]; o != "null" {
			hd.Set("Access-Control-Allow-Origin", o)
			hd.Set("Access-Control-Allow-Credentials", "true")
		}
		return Response{Status: 200, Header: hd}, nil
	}
	fs := CheckCORS(context.Background(), "https://a.example.com", fetch)
	if len(fs) != 1 || fs[0].Severity != "high" {
		t.Fatalf("%v", fs)
	}
}

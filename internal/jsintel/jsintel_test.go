package jsintel

import (
	"strings"
	"testing"
)

func has(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func TestAnalyze(t *testing.T) {
	js := `
	fetch("/api/v2/users?user_id=1&sort=asc");
	const a = 'https://cdn.example.com/static/app.json';
	axios.get("/internal/report.php", {params: {invoiceId: 3}});
	u.searchParams.get("redirect_uri");
	fd.append("avatar", file);
	const t = "application/json"; const img="/img/logo.png";
	var b = "my-bucket.s3.amazonaws.com/x"; var c="https://storage.googleapis.com/corp-assets/a";
	var dev = "https://staging-api.example.com/v1"; var lan="http://10.0.3.7:8080/admin"; var nip="a.127.0.0.1.nip.io";
	const Q = gql` + "`" + `query GetUserProfile($id: ID!) { user(id: $id) { email } }` + "`" + `;
	//# sourceMappingURL=app.min.js.map
	`
	in := Analyze([]byte(js), []string{"example.com"})
	for _, ep := range []string{"/api/v2/users?user_id=1&sort=asc", "https://cdn.example.com/static/app.json", "/internal/report.php"} {
		if !has(in.Endpoints, ep) {
			t.Errorf("missing endpoint %s in %v", ep, in.Endpoints)
		}
	}
	for _, bad := range []string{"application/json", "/img/logo.png"} {
		if has(in.Endpoints, bad) {
			t.Errorf("noise endpoint %s", bad)
		}
	}
	for _, p := range []string{"user_id", "sort", "invoiceId", "redirect_uri", "avatar"} {
		if !has(in.Params, p) {
			t.Errorf("missing param %s in %v", p, in.Params)
		}
	}
	if in.SourceMap != "app.min.js.map" {
		t.Errorf("sourcemap %q", in.SourceMap)
	}
	if !has(in.CloudRefs, "my-bucket.s3.amazonaws.com") || !has(in.CloudRefs, "storage.googleapis.com/corp-assets") {
		t.Errorf("cloud %v", in.CloudRefs)
	}
	if !has(in.Hosts, "staging-api.example.com") || !has(in.Hosts, "cdn.example.com") {
		t.Errorf("hosts %v", in.Hosts)
	}
	joined := strings.Join(in.InternalRefs, " ")
	if !strings.Contains(joined, "10.0.3.7:8080") || !strings.Contains(joined, "staging-api.example.com") {
		t.Errorf("internal %v", in.InternalRefs)
	}
	for _, r := range in.InternalRefs {
		if r == "127.0.0.1" {
			t.Errorf("127.0.0.1 extracted from inside a hostname: %v", in.InternalRefs)
		}
	}
	if !has(in.GraphQLOps, "query GetUserProfile") {
		t.Errorf("gql %v", in.GraphQLOps)
	}
}

func TestParseSourceMap(t *testing.T) {
	m, err := ParseSourceMap([]byte(`{"version":3,"sources":["webpack:///src/api/client.ts"],"sourcesContent":["export const k=1"]}`))
	if err != nil || len(m.Sources) != 1 || *m.SourcesContent[0] != "export const k=1" {
		t.Fatal(m, err)
	}
}

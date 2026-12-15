package secretanalyzer

import "testing"

func TestMask(t *testing.T) {
	cases := map[[2]string]string{
		{"AWS access key ID", "AKIAIOSFODNN7EXAMPLE"}:      "AKIA…MPLE",
		{"Hardcoded password-like assignment", "s3cr"}:     "••••",
		{"Hardcoded secret-like assignment", "abcdefghij"}: "ab…ij",
	}
	for in, want := range cases {
		if got := Mask(in[0], in[1]); got != want {
			t.Errorf("Mask(%q,%q)=%q want %q", in[0], in[1], got, want)
		}
	}
	pk := Mask("Private key block", "-----BEGIN PRIVATE KEY-----\nAAA\n-----END")
	if contains(pk, "AAA") || !contains(pk, "not shown") {
		t.Fatalf("private key preview leaked body: %q", pk)
	}
	got := Mask("Database/broker URI with embedded password", "postgres://admin:S3cretP@ss@db.example.com:5432/app")
	if got == "" || !contains(got, "admin:***@") || contains(got, "S3cret") {
		t.Fatalf("uri mask leaked or malformed: %q", got)
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && (indexOf(s, sub) >= 0) }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

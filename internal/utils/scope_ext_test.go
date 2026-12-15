package utils

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWildcardAndExclusions(t *testing.T) {
	dir := t.TempDir()
	scopeFile := filepath.Join(dir, "scope.txt")
	os.WriteFile(scopeFile, []byte("# program scope\n*.example.com\nshop.other.org  # exact\n"), 0600)
	exFile := filepath.Join(dir, "oos.txt")
	os.WriteFile(exFile, []byte("*.corp.example.com\nblog.example.com\n"), 0600)
	entries, err := ReadScopeFile(scopeFile)
	if err != nil {
		t.Fatal(err)
	}
	ex, err := ReadExclusions(exFile)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewScopeFull(entries.Exact, entries.Wildcards, false, ex)
	if err != nil {
		t.Fatal(err)
	}
	allow := []string{"example.com", "api.example.com", "shop.other.org"}
	deny := []string{"blog.example.com", "corp.example.com", "vpn.corp.example.com", "x.shop.other.org", "other.org", "example.com.evil.net"}
	for _, h := range allow {
		if !s.Contains(h) {
			t.Errorf("should allow %s", h)
		}
	}
	for _, h := range deny {
		if s.Contains(h) {
			t.Errorf("should deny %s", h)
		}
	}
	if got := s.WildcardRoots(); len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("wildcard roots %v", got)
	}
	if _, _, err := ParseScopeLine("a*.example.com"); err == nil {
		t.Fatal("mid-label wildcard must be rejected")
	}
}

func TestLegacyDomainModeWithExclusion(t *testing.T) {
	s, err := NewScopeFull([]string{"example.com"}, nil, true, []string{"*.legacy.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Contains("a.example.com") || s.Contains("x.legacy.example.com") {
		t.Fatal("exclusion not honored in -d mode")
	}
	if s.ContainsURL("https://x.legacy.example.com/") {
		t.Fatal("excluded URL accepted")
	}
}

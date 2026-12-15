package robots

import "testing"

func TestParse(t *testing.T) {
	r := Parse([]byte("User-agent: *\nDisallow: /admin/ # secret\nDisallow: /*.php$\nAllow: /api/public*\nDisallow: /\nSitemap: https://a.example.com/sitemap.xml\n"))
	if len(r.Paths) != 2 || r.Paths[0] != "/admin/" || r.Paths[1] != "/api/public" {
		t.Fatal(r.Paths)
	}
	if len(r.Sitemaps) != 1 {
		t.Fatal(r.Sitemaps)
	}
	locs := SitemapLocs([]byte(`<urlset><url><loc> https://a.example.com/p?a=1&amp;b=2 </loc></url><url><loc>javascript:x</loc></url></urlset>`), 10)
	if len(locs) != 1 || locs[0] != "https://a.example.com/p?a=1&b=2" {
		t.Fatal(locs)
	}
}

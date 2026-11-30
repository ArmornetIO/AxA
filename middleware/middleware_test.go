package middleware

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var page = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("page")) })

func crawl(t *testing.T, c Crawl) http.Handler {
	t.Helper()
	h, err := c.Handler(page)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

func TestCanonicalSiteListsItsPages(t *testing.T) {
	h := crawl(t, Crawl{
		Origin: "https://example.com/", Indexable: true, Disallow: []string{"/api/"},
		Pages: []Page{{Path: "/", Priority: "1.0"}, {Path: "/pricing"}, {Path: "/"}},
	})

	robots := get(h, "/robots.txt").Body.String()
	for _, want := range []string{"Allow: /\n", "Disallow: /api/\n", "Sitemap: https://example.com/sitemap.xml"} {
		if !strings.Contains(robots, want) {
			t.Errorf("robots.txt missing %q:\n%s", want, robots)
		}
	}

	sitemap := get(h, "/sitemap.xml").Body.String()
	if n := strings.Count(sitemap, "<loc>https://example.com/</loc>"); n != 1 {
		t.Errorf("root listed %d times, want 1:\n%s", n, sitemap)
	}
	if !strings.Contains(sitemap, "<loc>https://example.com/pricing</loc>") {
		t.Errorf("sitemap missing /pricing:\n%s", sitemap)
	}
	if strings.Contains(sitemap, "lastmod") {
		t.Errorf("sitemap carries a lastmod it cannot know:\n%s", sitemap)
	}

	if tag := get(h, "/pricing").Header().Get("X-Robots-Tag"); tag != "" {
		t.Errorf("the canonical site sent X-Robots-Tag %q", tag)
	}
}

// A closed host refuses both documents and closes every page: serving a
// sitemap beside "Disallow: /" is how a staging host gets indexed anyway.
func TestClosedHostRefusesEverything(t *testing.T) {
	h := crawl(t, Crawl{Pages: []Page{{Path: "/"}}})

	if body := get(h, "/robots.txt").Body.String(); !strings.Contains(body, "Disallow: /\n") || strings.Contains(body, "Sitemap:") {
		t.Errorf("robots.txt did not close the site:\n%s", body)
	}
	if code := get(h, "/sitemap.xml").Code; code != http.StatusNotFound {
		t.Errorf("/sitemap.xml = %d, want 404", code)
	}
	rec := get(h, "/anything")
	if rec.Body.String() != "page" || rec.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Errorf("page = %q with X-Robots-Tag %q", rec.Body.String(), rec.Header().Get("X-Robots-Tag"))
	}
}

func TestOriginIsChecked(t *testing.T) {
	for _, c := range []Crawl{
		{Indexable: true},
		{Origin: "example.com"},
		{Origin: "https://example.com/site"},
		{Origin: "javascript:alert(1)"},
	} {
		if _, err := c.Handler(page); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

// Only reads answer from here; anything else is the next handler's.
func TestOtherMethodsPassThrough(t *testing.T) {
	h := crawl(t, Crawl{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/robots.txt", nil))
	if rec.Body.String() != "page" {
		t.Errorf("POST /robots.txt = %q", rec.Body.String())
	}
}

func TestVerificationTagsAreEscaped(t *testing.T) {
	head := string(Crawl{Verification: map[string]string{
		"google-site-verification": `abc"><script>alert(1)</script>`,
		"msvalidate.01":            "",
	}}.Head())
	if !strings.HasPrefix(head, `<meta name="google-site-verification" content="abc&#34;&gt;`) {
		t.Errorf("tag missing or unescaped: %s", head)
	}
	if strings.Contains(head, "<script>") || strings.Contains(head, "msvalidate") {
		t.Errorf("unexpected head: %s", head)
	}
}

func TestHeaders(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
	})
	rec := get(Headers{HSTS: 365 * 24 * time.Hour}.Handler(inner), "/")
	for k, want := range map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "same-origin",
		"X-Frame-Options":           "SAMEORIGIN",
		"Strict-Transport-Security": "max-age=31536000",
		// The handler's own policy wins over the default.
		"Content-Security-Policy": "default-src 'self'",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}

	// The zero value sends only what is safe everywhere.
	zero := get(Headers{}.Handler(page), "/").Header()
	if got := zero.Get("Content-Security-Policy"); got != BaselineCSP {
		t.Errorf("zero CSP = %q", got)
	}
	if got := zero.Get("X-Permitted-Cross-Domain-Policies"); got != "none" {
		t.Errorf("X-Permitted-Cross-Domain-Policies = %q", got)
	}
	for _, k := range []string{"Strict-Transport-Security", "Permissions-Policy", "Cross-Origin-Resource-Policy",
		"Cross-Origin-Opener-Policy", "Content-Security-Policy-Report-Only"} {
		if got := zero.Get(k); got != "" {
			t.Errorf("zero value sent %s %q", k, got)
		}
	}

	opted := get(Headers{
		HSTS: 365 * 24 * time.Hour, HSTSPreload: true,
		CSP: "default-src 'self'", CSPReportOnly: "script-src 'self'",
		PermissionsPolicy: DenyPowerfulFeatures, CrossOriginResourcePolicy: "same-site", CrossOriginOpenerPolicy: "same-origin",
	}.Handler(page), "/").Header()
	for k, want := range map[string]string{
		// Preload is refused by the lists without includeSubDomains.
		"Strict-Transport-Security":           "max-age=31536000; includeSubDomains; preload",
		"Content-Security-Policy":             "default-src 'self'",
		"Content-Security-Policy-Report-Only": "script-src 'self'",
		"Permissions-Policy":                  DenyPowerfulFeatures,
		"Cross-Origin-Resource-Policy":        "same-site",
		"Cross-Origin-Opener-Policy":          "same-origin",
	} {
		if got := opted.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

package middleware

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// Crawl is what a site tells search engines: /robots.txt, /sitemap.xml, and
// whether its pages may be indexed at all.
//
// Nothing here reads the request. The origin is configuration, because a
// canonical URL or a sitemap entry that echoes Host or X-Forwarded-Proto
// reflects caller-controlled input into a document handed to a crawler.
type Crawl struct {
	// Origin is the absolute origin the site is published at
	// ("https://example.com", no path). Required when Indexable.
	Origin string
	// Indexable opens the site to search engines. Leave it false on every host
	// but the canonical one: a staging host that gets indexed outranks the real
	// site for its own name and is slow to undo, whereas a real site that forgot
	// to opt in is noticed within a week.
	Indexable bool
	// Disallow are path prefixes robots.txt asks a crawler to skip. It is a
	// request, not an access control, and a published one: every entry
	// advertises its path, so list only what a visitor could already infer.
	Disallow []string
	// Pages are the URLs the sitemap lists.
	Pages []Page
	// Verification are search-console ownership tokens, keyed by the meta name
	// each provider asks for ("google-site-verification", "msvalidate.01").
	Verification map[string]string
}

// Page is one sitemap entry. Path is site-relative.
type Page struct {
	Path       string
	ChangeFreq string
	Priority   string
}

// Handler answers /robots.txt and /sitemap.xml and passes everything else to
// next. Both documents are rendered here, once.
//
// It goes in front of any sign-in gate: a robots.txt that redirects to a login
// page tells a crawler the whole site is closed.
func (c Crawl) Handler(next http.Handler) (http.Handler, error) {
	origin := strings.TrimSuffix(c.Origin, "/")
	if c.Origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.RawQuery != "" {
			return nil, fmt.Errorf("middleware: crawl origin %q is not an absolute origin like https://example.com", c.Origin)
		}
	}
	// A sitemap's <loc> must be absolute, so an indexable site with no origin
	// has no valid document to serve.
	if c.Indexable && origin == "" {
		return nil, errors.New("middleware: an indexable site needs an origin")
	}

	robots := c.robots(origin)
	var sitemap []byte
	if c.Indexable {
		var err error
		if sitemap, err = c.sitemap(origin); err != nil {
			return nil, err
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			switch r.URL.Path {
			case "/robots.txt":
				write(w, "text/plain; charset=utf-8", robots)
				return
			case "/sitemap.xml":
				// A closed host has just told the same crawler "Disallow: /", and a
				// submitted sitemap outranks robots.txt as a discovery hint in some
				// crawlers, which is how a staging host gets indexed anyway.
				if sitemap == nil {
					http.NotFound(w, r)
					return
				}
				write(w, "application/xml; charset=utf-8", sitemap)
				return
			}
		}
		if !c.Indexable {
			// A header and not a <meta>, so it covers every response, and the
			// pages need no rewriting. A page prerendered for the real site bakes
			// `index, follow`; a crawler obeys the most restrictive directive it
			// finds, so this one closes it and nothing can reopen it.
			w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		}
		next.ServeHTTP(w, r)
	}), nil
}

// Head is the verification <meta> tags, for the host to put in every page's
// <head>. A verifier fetches the page and reads the tag from the HTML, so a tag
// written by client-side script never passes: it has to be in the served
// bytes.
//
// Both halves are escaped: they land verbatim in an attribute. Sorted, so a
// page renders byte-identical between restarts.
func (c Crawl) Head() []byte {
	names := make([]string, 0, len(c.Verification))
	for name, tok := range c.Verification {
		if tok != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, name := range names {
		fmt.Fprintf(&b, `<meta name="%s" content="%s">`, html.EscapeString(name), html.EscapeString(c.Verification[name]))
	}
	return b.Bytes()
}

func (c Crawl) robots(origin string) []byte {
	var b bytes.Buffer
	if !c.Indexable {
		b.WriteString("# This host is not the canonical site.\nUser-agent: *\nDisallow: /\n")
		return b.Bytes()
	}
	b.WriteString("User-agent: *\nAllow: /\n")
	for _, d := range c.Disallow {
		fmt.Fprintf(&b, "Disallow: %s\n", d)
	}
	fmt.Fprintf(&b, "\nSitemap: %s/sitemap.xml\n", origin)
	return b.Bytes()
}

// urlset is the sitemaps.org 0.9 schema, the one Google reads.
type urlset struct {
	XMLName xml.Name     `xml:"urlset"`
	NS      string       `xml:"xmlns,attr"`
	URLs    []sitemapURL `xml:"url"`
}

// sitemapURL has no <lastmod>: a build time is not when a page changed, and a
// crawler that learns the field means nothing here ignores it everywhere.
type sitemapURL struct {
	Loc        string `xml:"loc"`
	ChangeFreq string `xml:"changefreq,omitempty"`
	Priority   string `xml:"priority,omitempty"`
}

func (c Crawl) sitemap(origin string) ([]byte, error) {
	set := urlset{NS: "http://www.sitemaps.org/schemas/sitemap/0.9"}
	seen := map[string]bool{}
	for _, p := range c.Pages {
		if seen[p.Path] {
			continue
		}
		seen[p.Path] = true
		set.URLs = append(set.URLs, sitemapURL{Loc: origin + p.Path, ChangeFreq: p.ChangeFreq, Priority: p.Priority})
	}
	body, err := xml.MarshalIndent(set, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), append(body, '\n')...), nil
}

func write(w http.ResponseWriter, contentType string, body []byte) {
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

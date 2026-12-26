// Package middleware is the HTTP protection a site puts in front of every
// handler it serves: the response headers that stop framing and sniffing, and
// the answer it gives search engines.
//
// Each piece is a plain func(http.Handler) http.Handler, and the package is
// standard library only, so a static file server can wear it without linking
// the identity broker.
package middleware

import (
	"net/http"
	"strconv"
	"time"
)

// BaselineCSP is the policy sent when Headers.CSP is empty. Every directive in
// it restricts something no ordinary page needs, so it breaks nothing: framing
// by other sites, a <base> that repoints relative URLs, and plugins. It sets no
// script-src, which only the host can write without breaking its own pages.
const BaselineCSP = "frame-ancestors 'self'; base-uri 'self'; object-src 'none'"

// DenyPowerfulFeatures is a Permissions-Policy that turns off the device APIs
// a typical site never calls, so an injected script cannot call them either.
// It leaves out the clipboard, fullscreen and WebAuthn, which ordinary pages
// do use.
const DenyPowerfulFeatures = "accelerometer=(), bluetooth=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(), midi=(), payment=(), serial=(), usb=()"

// Headers sets the protective response headers on everything the next handler
// serves. They are defaults: a handler that sets its own value for one of them
// replaces it.
//
// Everything always sent is safe on any site. The rest are fields, because
// each can break a site in a way only its owner can judge.
type Headers struct {
	// HSTS is how long a browser keeps refusing plain HTTP for this host. Zero
	// sends no Strict-Transport-Security, which is right on a host that is not
	// always served over TLS: a browser that has seen the header cannot reach
	// it over HTTP again until the time runs out.
	HSTS time.Duration
	// HSTSIncludeSubDomains extends HSTS to every subdomain, so turn it on only
	// when none of them is served over plain HTTP.
	HSTSIncludeSubDomains bool
	// HSTSPreload asks to be compiled into browsers' HTTPS-only lists, which is
	// close to permanent. It implies HSTSIncludeSubDomains, which the lists
	// require, and needs an HSTS of at least a year.
	HSTSPreload bool
	// CSP replaces BaselineCSP whole. Keep frame-ancestors in it, or
	// X-Frame-Options is the only framing protection left.
	CSP string
	// CSPReportOnly is sent as Content-Security-Policy-Report-Only: a stricter
	// policy a browser reports violations of without enforcing it, which is how
	// a script-src is rolled out without breaking pages.
	CSPReportOnly string
	// PermissionsPolicy is sent as is; DenyPowerfulFeatures is the usual value.
	// Empty sends none.
	PermissionsPolicy string
	// CrossOriginResourcePolicy stops other sites embedding this one's
	// responses ("same-site" or "same-origin"). Empty sends none. A response
	// meant for other sites, like an embeddable script, sets "cross-origin"
	// itself.
	CrossOriginResourcePolicy string
	// CrossOriginOpenerPolicy separates this site's windows from the windows of
	// other sites. "same-origin" cuts window.opener for a popup opened from
	// another site, which breaks sign-in popups. Empty sends none.
	CrossOriginOpenerPolicy string
}

// Handler wraps next.
func (h Headers) Handler(next http.Handler) http.Handler {
	set := http.Header{}
	set.Set("X-Content-Type-Options", "nosniff")
	// Same-origin and not no-referrer: one page can still tell which of the
	// site's own pages sent a visitor, and nothing leaks to another site.
	set.Set("Referrer-Policy", "same-origin")
	// Both, because X-Frame-Options is what older browsers read and
	// frame-ancestors is what newer ones prefer. 'self' keeps the site's own
	// previews, which frame its pages, working.
	set.Set("X-Frame-Options", "SAMEORIGIN")
	set.Set("Content-Security-Policy", BaselineCSP)
	set.Set("X-Permitted-Cross-Domain-Policies", "none")
	if h.CSP != "" {
		set.Set("Content-Security-Policy", h.CSP)
	}
	if h.HSTS > 0 {
		v := "max-age=" + strconv.Itoa(int(h.HSTS.Seconds()))
		if h.HSTSIncludeSubDomains || h.HSTSPreload {
			v += "; includeSubDomains"
		}
		if h.HSTSPreload {
			v += "; preload"
		}
		set.Set("Strict-Transport-Security", v)
	}
	for _, opt := range []struct{ name, v string }{
		{"Content-Security-Policy-Report-Only", h.CSPReportOnly},
		{"Permissions-Policy", h.PermissionsPolicy},
		{"Cross-Origin-Resource-Policy", h.CrossOriginResourcePolicy},
		{"Cross-Origin-Opener-Policy", h.CrossOriginOpenerPolicy},
	} {
		if opt.v != "" {
			set.Set(opt.name, opt.v)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		for name, v := range set {
			hd.Set(name, v[0])
		}
		next.ServeHTTP(w, r)
	})
}

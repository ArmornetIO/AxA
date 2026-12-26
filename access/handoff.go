package access

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ArmornetIO/axa/authn"
)

// HandOff signs a person in on the host's own domain and hands the result to
// an app at its own hostname. An identity provider redirects to the URIs a
// client registered and no wildcard, so an app host cannot run the round trip
// itself: the host's Start and Callback do, and the app host's Claim turns a
// one-time code into a session cookie that only that host receives.
//
// Start and Callback run on the host's domain; Claim and Session on the app
// host. Like Proxy, every step RETURNS a Result and writes nothing.
type HandOff struct {
	Broker  Broker
	PreAuth authn.PreAuthStore
	// Keys is the key set of the org that publishes host, read per request so
	// a rotation takes effect without a restart. The code and the session are
	// minted under that set's issuer + "/code" and "/session", so neither
	// stands in for the other, for an assertion, or for another org's.
	Keys func(ctx context.Context, host string) (*KeySet, error)

	// Domain is the parent of every app host ("armornet.ai"). A host outside it
	// is refused, so Start is never an open redirect.
	Domain string
	// App reports whether host is a published app. A name nobody publishes
	// gets no sign-in, so it cannot be used to phish one.
	App func(ctx context.Context, host string) bool
	// Custom reports whether host, outside Domain, is an app's own hostname
	// whose owner the host has proven (by DNS) and still serves. Nil means
	// only hosts under Domain sign in.
	Custom func(ctx context.Context, host string) bool

	// Cookie framing for the round trip on the host's domain, as for Proxy.
	PreAuthCookie func(id string) *http.Cookie
	ClearPreAuth  func() *http.Cookie
	ReadPreAuth   func(r *http.Request) string

	Now   func() time.Time
	NewID func() string
}

const (
	// CodeTTL bounds the code's life in a URL: one redirect, no more.
	CodeTTL = 60 * time.Second
	// SessionTTL is a working day, as the console's proxy session.
	SessionTTL = 12 * time.Hour
	// SessionCookie is host-only by its prefix: the browser refuses it with a
	// Domain, so one app host's session never reaches another's.
	SessionCookie = "__Host-armornet-access"
	// ClaimPath is where an app host takes the code. The edge answers it before
	// any app sees the request.
	ClaimPath = "/.armornet/claim"

	codeRow = "access-code:"
)

// appLabel is one DNS label; the app and the org slug inside it are the
// host's to split.
var appLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// AppHost reports whether host is one label directly under domain.
func AppHost(host, domain string) bool {
	label, ok := strings.CutSuffix(host, "."+domain)
	return ok && domain != "" && appLabel.MatchString(label)
}

// known is the one check on where a sign-in may land, so neither Start nor
// Callback is an open redirect.
func (h *HandOff) known(ctx context.Context, host string) bool {
	if AppHost(host, h.Domain) {
		return h.App != nil && h.App(ctx, host)
	}
	return h.Custom != nil && h.Custom(ctx, host)
}

func (h *HandOff) sets(ctx context.Context, host string) (codes, sessions *KeySet, err error) {
	k, err := h.Keys(ctx, host)
	if err != nil {
		return nil, nil, err
	}
	return k.Derive(k.iss()+"/code", CodeTTL), k.Derive(k.iss()+"/session", SessionTTL), nil
}

// Start begins sign-in for GET ?host=&path=.
func (h *HandOff) Start(ctx context.Context, r *http.Request) Result {
	q := r.URL.Query()
	host, path := strings.ToLower(q.Get("host")), cleanPath(q.Get("path"))
	if !h.known(ctx, host) {
		return Result{Status: http.StatusNotFound, Reason: ReasonUnknownApp}
	}
	pre := authn.PreAuthSession{
		ID:        h.newID(),
		ExpiresAt: h.now().Add(PreAuthTTL),
		ReturnTo:  "https://" + host + path,
	}
	var err error
	if pre.State, err = authn.RandomToken(); err != nil {
		return unavailable()
	}
	if pre.Nonce, err = authn.RandomToken(); err != nil {
		return unavailable()
	}
	if pre.CodeVerifier, err = authn.RandomToken(); err != nil {
		return unavailable()
	}
	if err := h.PreAuth.Create(ctx, pre); err != nil {
		return unavailable()
	}
	target, err := h.Broker.Start(ctx, pre)
	if err != nil {
		return unavailable()
	}
	return Result{Status: http.StatusSeeOther, Location: target, Reason: ReasonInvalidToken,
		SetCookies: []*http.Cookie{h.PreAuthCookie(pre.ID)}}
}

// Callback finishes the round trip and sends the browser to the app host with
// a one-time code.
func (h *HandOff) Callback(ctx context.Context, r *http.Request) Result {
	id := h.ReadPreAuth(r)
	if id == "" {
		return Result{Status: http.StatusUnauthorized, Reason: ReasonInvalidToken}
	}
	pre, err := h.PreAuth.Get(ctx, id)
	if err != nil {
		return Result{Status: http.StatusUnauthorized, Reason: ReasonInvalidToken}
	}
	_ = h.PreAuth.Delete(ctx, pre.ID)
	cleared := []*http.Cookie{h.ClearPreAuth()}

	// Recorded by Start from a checked host, but re-checked: the row is the
	// only thing deciding where a fresh code goes.
	u, err := url.Parse(pre.ReturnTo)
	if err != nil || u.Scheme != "https" || u.Port() != "" || !h.known(ctx, u.Host) {
		return Result{Status: http.StatusBadRequest, Reason: ReasonUnknownApp, SetCookies: cleared}
	}
	who, err := h.Broker.Finish(ctx, pre, r)
	if err != nil {
		return Result{Status: http.StatusUnauthorized, Reason: ReasonInvalidToken, SetCookies: cleared}
	}
	codes, _, err := h.sets(ctx, u.Host)
	if err != nil {
		return Result{Status: http.StatusServiceUnavailable, Reason: ReasonDisabled, SetCookies: cleared}
	}
	code, _, err := codes.MintClaims(Claims{Subject: who.Subject, Email: who.Email, Groups: who.Groups, Audience: u.Host}, CodeTTL, h.now())
	if err != nil {
		return Result{Status: http.StatusServiceUnavailable, Reason: ReasonDisabled, SetCookies: cleared}
	}
	c, _ := codes.Verify(code, u.Host, h.now())
	// The row makes the code single use and carries the path, so the claim URL
	// holds nothing the browser could change to land elsewhere.
	if err := h.PreAuth.Create(ctx, authn.PreAuthSession{ID: codeRow + c.ID, ExpiresAt: h.now().Add(CodeTTL), ReturnTo: cleanPath(u.RequestURI())}); err != nil {
		return Result{Status: http.StatusServiceUnavailable, Reason: ReasonDisabled, SetCookies: cleared}
	}
	claim := url.URL{Scheme: "https", Host: u.Host, Path: ClaimPath, RawQuery: url.Values{"code": {code}}.Encode()}
	return Result{Status: http.StatusSeeOther, Location: claim.String(), Reason: ReasonOK, SetCookies: cleared}
}

// Claim runs on the app host: host is the one the request arrived for, never
// a parameter. It spends the code and sets the session cookie.
func (h *HandOff) Claim(ctx context.Context, r *http.Request, host string) Result {
	codes, sessions, err := h.sets(ctx, host)
	if err != nil {
		return unavailable()
	}
	c, err := codes.Verify(r.URL.Query().Get("code"), host, h.now())
	if err != nil {
		return Result{Status: http.StatusBadRequest, Reason: ReasonInvalidToken}
	}
	row, err := h.PreAuth.Get(ctx, codeRow+c.ID)
	if err != nil {
		return Result{Status: http.StatusBadRequest, Reason: ReasonInvalidToken}
	}
	_ = h.PreAuth.Delete(ctx, row.ID)
	session, _, err := sessions.MintClaims(Claims{Subject: c.Subject, Email: c.Email, Groups: c.Groups, Audience: host}, SessionTTL, h.now())
	if err != nil {
		return unavailable()
	}
	return Result{Status: http.StatusSeeOther, Location: cleanPath(row.ReturnTo), Reason: ReasonOK,
		SetCookies: []*http.Cookie{{
			Name: SessionCookie, Value: session, Path: "/", MaxAge: int(SessionTTL.Seconds()),
			Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		}}}
}

// Session reads the app host's cookie.
func (h *HandOff) Session(ctx context.Context, r *http.Request, host string) (Claims, bool) {
	ck, err := r.Cookie(SessionCookie)
	if err != nil {
		return Claims{}, false
	}
	_, sessions, err := h.sets(ctx, host)
	if err != nil {
		return Claims{}, false
	}
	c, err := sessions.Verify(ck.Value, host, h.now())
	return c, err == nil
}

// StartURL is where an app host sends a browser with no session.
func StartURL(start, host string, r *http.Request) string {
	return start + "?" + url.Values{"host": {host}, "path": {r.URL.RequestURI()}}.Encode()
}

// cleanPath keeps a path and query on the same host: "//evil" and "/\evil"
// are origins to a browser, and the claim path would loop.
func cleanPath(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.HasPrefix(p, ClaimPath) {
		return "/"
	}
	return p
}

func (h *HandOff) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now().UTC()
}

func (h *HandOff) newID() string {
	if h.NewID != nil {
		return h.NewID()
	}
	id, _ := authn.RandomToken()
	return id
}

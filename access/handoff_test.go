package access

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func newHandOff(t *testing.T) (*HandOff, *memPreAuth, *time.Time) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	base := NewKeySet("", "k1", priv, nil)
	now := time.Unix(1_800_000_000, 0)
	pre := newMemPreAuth()
	return &HandOff{
		Broker:        &fakeBroker{target: "https://idp.test/auth", who: Identity{Subject: "sub-1", Email: "a@x.test", Groups: []string{"ops"}}},
		PreAuth:       pre,
		Keys:          func(context.Context, string) (*KeySet, error) { return base, nil },
		Domain:        "apps.test",
		App:           func(_ context.Context, host string) bool { return host == "wiki-acme.apps.test" },
		PreAuthCookie: func(id string) *http.Cookie { return &http.Cookie{Name: "pre", Value: id} },
		ClearPreAuth:  func() *http.Cookie { return &http.Cookie{Name: "pre", MaxAge: -1} },
		ReadPreAuth: func(r *http.Request) string {
			c, err := r.Cookie("pre")
			if err != nil {
				return ""
			}
			return c.Value
		},
		Now: func() time.Time { return now },
	}, pre, &now
}

// signIn runs Start and Callback and returns the claim URL.
func signIn(t *testing.T, h *HandOff, host, path string) *url.URL {
	t.Helper()
	ctx := context.Background()
	res := h.Start(ctx, httptest.NewRequest("GET", "/access/start?"+url.Values{"host": {host}, "path": {path}}.Encode(), nil))
	if res.Status != http.StatusSeeOther {
		t.Fatalf("start = %d %s", res.Status, res.Reason)
	}
	cb := httptest.NewRequest("GET", "/access/callback", nil)
	cb.AddCookie(res.SetCookies[0])
	res = h.Callback(ctx, cb)
	if res.Status != http.StatusSeeOther {
		t.Fatalf("callback = %d %s", res.Status, res.Reason)
	}
	u, _ := url.Parse(res.Location)
	return u
}

func claim(h *HandOff, u *url.URL, host string) Result {
	return h.Claim(context.Background(), httptest.NewRequest("GET", u.RequestURI(), nil), host)
}

func TestHandOff(t *testing.T) {
	h, _, now := newHandOff(t)
	u := signIn(t, h, "wiki-acme.apps.test", "/page?q=1")
	if u.Host != "wiki-acme.apps.test" || u.Path != ClaimPath {
		t.Fatalf("claim url %s", u)
	}

	// Another app host cannot spend the code.
	if res := claim(h, u, "evil-acme.apps.test"); res.Status != http.StatusBadRequest {
		t.Fatalf("code spent on the wrong host: %d", res.Status)
	}
	res := claim(h, u, "wiki-acme.apps.test")
	if res.Status != http.StatusSeeOther || res.Location != "/page?q=1" {
		t.Fatalf("claim = %d %q", res.Status, res.Location)
	}
	ck := res.SetCookies[0]
	if ck.Name != SessionCookie || ck.Domain != "" || !ck.Secure || !ck.HttpOnly {
		t.Fatalf("cookie %+v", ck)
	}
	// Single use.
	if res := claim(h, u, "wiki-acme.apps.test"); res.Status != http.StatusBadRequest {
		t.Fatalf("code spent twice: %d", res.Status)
	}

	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(ck)
	c, ok := h.Session(context.Background(), r, "wiki-acme.apps.test")
	if !ok || c.Subject != "sub-1" || c.Email != "a@x.test" || len(c.Groups) != 1 {
		t.Fatalf("session = %+v %v", c, ok)
	}
	if _, ok := h.Session(context.Background(), r, "other-acme.apps.test"); ok {
		t.Fatal("one host's cookie read as another's")
	}
	// The code is not a session, nor a session a code.
	code := u.Query().Get("code")
	_, sessions, _ := h.sets(context.Background(), "wiki-acme.apps.test")
	if _, err := sessions.Verify(code, "wiki-acme.apps.test", *now); err == nil {
		t.Fatal("a code verified as a session")
	}
}

func TestHandOffRefusesAndExpires(t *testing.T) {
	h, _, now := newHandOff(t)
	for _, host := range []string{"nobody-acme.apps.test", "evil.test", "a.b.apps.test", "wiki-acme.apps.test.evil.test"} {
		res := h.Start(context.Background(), httptest.NewRequest("GET", "/access/start?host="+url.QueryEscape(host), nil))
		if res.Status != http.StatusNotFound {
			t.Fatalf("start for %q = %d", host, res.Status)
		}
	}
	u := signIn(t, h, "wiki-acme.apps.test", "//evil.test/")
	*now = now.Add(CodeTTL + time.Minute)
	if res := claim(h, u, "wiki-acme.apps.test"); res.Status != http.StatusBadRequest {
		t.Fatalf("expired code accepted: %d", res.Status)
	}
	*now = now.Add(-CodeTTL - time.Minute)
	if res := claim(h, u, "wiki-acme.apps.test"); res.Location != "/" {
		t.Fatalf("protocol-relative path kept: %q", res.Location)
	}
}

// An org's own hostname signs in only while the host vouches for it, and a
// session there is that host's alone.
func TestHandOffCustomHost(t *testing.T) {
	h, _, _ := newHandOff(t)
	start := func(host string) int {
		return h.Start(context.Background(), httptest.NewRequest("GET", "/access/start?host="+url.QueryEscape(host), nil)).Status
	}
	if start("wiki.example.com") != http.StatusNotFound {
		t.Fatal("a custom host signed in with no Custom seam")
	}
	served := true
	h.Custom = func(_ context.Context, host string) bool { return served && host == "wiki.example.com" }
	if start("evil.example.com") != http.StatusNotFound {
		t.Fatal("a host nobody vouched for signed in")
	}
	u := signIn(t, h, "wiki.example.com", "/")
	if u.Host != "wiki.example.com" {
		t.Fatalf("claim url %s", u)
	}
	res := claim(h, u, "wiki.example.com")
	if res.Status != http.StatusSeeOther {
		t.Fatalf("claim = %d", res.Status)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(res.SetCookies[0])
	if _, ok := h.Session(context.Background(), r, "wiki-acme.apps.test"); ok {
		t.Fatal("the custom host's session read on the armornet host")
	}

	// Removed between Start and Callback: no code is sent there.
	pre := h.Start(context.Background(), httptest.NewRequest("GET", "/access/start?host=wiki.example.com", nil))
	served = false
	cb := httptest.NewRequest("GET", "/access/callback", nil)
	cb.AddCookie(pre.SetCookies[0])
	if res := h.Callback(context.Background(), cb); res.Status != http.StatusBadRequest {
		t.Fatalf("callback to a removed host = %d", res.Status)
	}
}

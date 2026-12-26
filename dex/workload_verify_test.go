package dex

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ArmornetIO/axa/internal/dex/pkg/httpclient"
	dexstorage "github.com/ArmornetIO/axa/internal/dex/storage"
	"github.com/ArmornetIO/axa/internal/dex/storage/memory"
	jose "github.com/go-jose/go-jose/v4"
)

// fakeRecorder keeps every signal so a row can assert on the reason it was
// refused for, not just that it was refused.
type verifyRecorder struct {
	mu      sync.Mutex
	done    []verifyResult
	reasons []verifyReason
	jwks    map[jwksOutcome]map[jwksTrigger]int
}

func newFakeRecorder() *verifyRecorder {
	return &verifyRecorder{jwks: map[jwksOutcome]map[jwksTrigger]int{}}
}

func (r *verifyRecorder) verifyDone(_ context.Context, res verifyResult, _ time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done = append(r.done, res)
}

func (r *verifyRecorder) verifyFailed(_ context.Context, reason verifyReason) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reasons = append(r.reasons, reason)
}

func (r *verifyRecorder) jwksFetched(_ context.Context, o jwksOutcome, t jwksTrigger) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.jwks[o] == nil {
		r.jwks[o] = map[jwksTrigger]int{}
	}
	r.jwks[o][t]++
}

func (r *verifyRecorder) tokenIssued(context.Context, time.Duration, boundBy) {}

func (r *verifyRecorder) jwksCount(o jwksOutcome) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.jwks[o] {
		n += c
	}
	return n
}

func (r *verifyRecorder) jwksTriggered(o jwksOutcome, t jwksTrigger) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.jwks[o][t]
}

func (r *verifyRecorder) snapshot() ([]verifyResult, []verifyReason) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]verifyResult(nil), r.done...), append([]verifyReason(nil), r.reasons...)
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// testIssuer is an upstream OIDC IdP: discovery plus a JWKS whose keys,
// Cache-Control and health a test can change mid-run.
type oidcTestIssuer struct {
	srv       *httptest.Server
	mu        sync.Mutex
	keys      []jose.JSONWebKey
	cacheCtl  string
	discIss   string // "" = the server's own URL
	fail      bool
	jwksFetch atomic.Int64
}

func newTestIssuer(t *testing.T, keys ...jose.JSONWebKey) *oidcTestIssuer {
	t.Helper()
	ti := &oidcTestIssuer{keys: keys}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		ti.mu.Lock()
		iss, fail := ti.discIss, ti.fail
		ti.mu.Unlock()
		if fail {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		if iss == "" {
			iss = ti.srv.URL
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "jwks_uri": ti.srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		ti.jwksFetch.Add(1)
		ti.mu.Lock()
		set := jose.JSONWebKeySet{Keys: append([]jose.JSONWebKey(nil), ti.keys...)}
		cc, fail := ti.cacheCtl, ti.fail
		ti.mu.Unlock()
		if fail {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		if cc != "" {
			w.Header().Set("Cache-Control", cc)
		}
		_ = json.NewEncoder(w).Encode(set)
	})
	ti.srv = httptest.NewServer(mux)
	t.Cleanup(ti.srv.Close)
	return ti
}

func (ti *oidcTestIssuer) set(f func(ti *oidcTestIssuer)) {
	ti.mu.Lock()
	defer ti.mu.Unlock()
	f(ti)
}

// testKey is a signing key and the public JWK the issuer serves for it.
type testKey struct {
	alg  jose.SignatureAlgorithm
	priv crypto.Signer
	kid  string
}

func (k testKey) jwk() jose.JSONWebKey {
	return jose.JSONWebKey{Key: k.priv.Public(), KeyID: k.kid, Algorithm: string(k.alg), Use: "sig"}
}

var (
	keysOnce sync.Once
	rsa2048  *rsa.PrivateKey
	rsaOther *rsa.PrivateKey
	rsa1024  *rsa.PrivateKey
	ecP256   *ecdsa.PrivateKey
	edKey    ed25519.PrivateKey
)

func testKeys(t *testing.T) {
	t.Helper()
	keysOnce.Do(func() {
		var errs [5]error
		rsa2048, errs[0] = rsa.GenerateKey(rand.Reader, 2048)
		rsaOther, errs[1] = rsa.GenerateKey(rand.Reader, 2048)
		rsa1024, errs[2] = rsa.GenerateKey(rand.Reader, 1024)
		ecP256, errs[3] = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		_, edKey, errs[4] = ed25519.GenerateKey(rand.Reader)
		if err := errors.Join(errs[:]...); err != nil {
			panic(err)
		}
	})
}

type claims map[string]any

func baseClaims(iss string, now time.Time) claims {
	return claims{
		"iss": iss,
		"sub": "svc-build@org-a",
		"aud": []string{"armornet"},
		"iat": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(),
	}
}

func sign(t *testing.T, k testKey, typ string, c claims) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: k.alg,
		Key:       jose.JSONWebKey{Key: k.priv, KeyID: k.kid},
	}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func b64(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// signHS256WithPublicKey is the key-confusion attack: an HMAC keyed with the
// RSA public key a verifier would otherwise check RS256 with.
func signHS256WithPublicKey(t *testing.T, pub *rsa.PublicKey, kid string, c claims) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.HS256,
		Key:       jose.JSONWebKey{Key: der, KeyID: kid},
	}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(c)
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := jws.CompactSerialize()
	return raw
}

func newTestConnectors(t *testing.T) (*connectorStore, func(id, typ string, cfg any)) {
	t.Helper()
	stor := memory.New(slog.New(slog.NewTextHandler(io.Discard, nil)))
	add := func(id, typ string, cfg any) {
		b, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := stor.CreateConnector(context.Background(), dexstorage.Connector{ID: id, Type: typ, Name: id, Config: b}); err != nil {
			t.Fatal(err)
		}
	}
	return &connectorStore{storage: stor, secrets: &staticResolver{}}, add
}

func newTestVerifier(conns *connectorStore, secure bool, clk *fakeClock) (*upstreamVerifier, *verifyRecorder) {
	v := newUpstreamVerifier(conns, secure)
	rec := newFakeRecorder()
	v.rec = rec
	v.now = clk.Now
	return v, rec
}

func TestWorkloadVerify(t *testing.T) {
	testKeys(t)
	k1 := testKey{alg: jose.RS256, priv: rsa2048, kid: "k1"}
	wrong := testKey{alg: jose.RS256, priv: rsaOther, kid: "k1"}
	weak := testKey{alg: jose.RS256, priv: rsa1024, kid: "weak"}
	ec := testKey{alg: jose.ES256, priv: ecP256, kid: "ec"}
	ed := testKey{alg: jose.EdDSA, priv: edKey, kid: "ed"}
	orgBKey := testKey{alg: jose.RS256, priv: rsaOther, kid: "b1"}

	idpA := newTestIssuer(t, k1.jwk(), weak.jwk(), ec.jwk(), ed.jwk())
	idpB := newTestIssuer(t, orgBKey.jwk())
	liar := newTestIssuer(t, k1.jwk())
	liar.set(func(ti *oidcTestIssuer) { ti.discIss = "https://someone-else.example" })

	conns, add := newTestConnectors(t)
	add("org-a", "oidc", map[string]any{"issuer": idpA.srv.URL, "clientID": "c", "clientSecret": "s"})
	add("org-b", "oidc", map[string]any{"issuer": idpB.srv.URL, "clientID": "c", "clientSecret": "s"})
	add("liar", "oidc", map[string]any{"issuer": liar.srv.URL, "clientID": "c", "clientSecret": "s"})
	add("saml", "saml", map[string]any{"ssoURL": idpA.srv.URL})

	start := time.Now()
	issA := idpA.srv.URL
	with := func(mod func(c claims)) claims {
		c := baseClaims(issA, start)
		mod(c)
		return c
	}
	noop := func(claims) {}

	rows := []struct {
		name      string
		connector string
		secure    bool
		token     func(t *testing.T) string
		reason    verifyReason // "" = must pass
	}{
		{name: "valid RS256", connector: "org-a", token: func(t *testing.T) string { return sign(t, k1, "JWT", with(noop)) }},
		{name: "valid ES256", connector: "org-a", token: func(t *testing.T) string { return sign(t, ec, "JWT", with(noop)) }},
		{name: "valid EdDSA", connector: "org-a", token: func(t *testing.T) string { return sign(t, ed, "JWT", with(noop)) }},
		{name: "typ absent", connector: "org-a", token: func(t *testing.T) string { return sign(t, k1, "", with(noop)) }},
		{name: "typ at+jwt", connector: "org-a", token: func(t *testing.T) string { return sign(t, k1, "at+jwt", with(noop)) }},
		{name: "no name claim", connector: "org-a", token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(func(c claims) { delete(c, "name"); delete(c, "email") }))
		}},
		{name: "expired", connector: "org-a", reason: verifyReasonClaims, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(func(c claims) { c["exp"] = start.Add(-time.Second).Unix() }))
		}},
		{name: "no exp", connector: "org-a", reason: verifyReasonClaims, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(func(c claims) { delete(c, "exp") }))
		}},
		{name: "nbf 10m ahead", connector: "org-a", reason: verifyReasonClaims, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(func(c claims) { c["nbf"] = start.Add(10 * time.Minute).Unix() }))
		}},
		{name: "no sub", connector: "org-a", reason: verifyReasonClaims, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(func(c claims) { delete(c, "sub") }))
		}},
		{name: "wrong iss claim", connector: "org-a", reason: verifyReasonClaims, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(func(c claims) { c["iss"] = idpB.srv.URL }))
		}},
		{name: "wrong key, same kid", connector: "org-a", reason: verifyReasonSignature, token: func(t *testing.T) string {
			return sign(t, wrong, "JWT", with(noop))
		}},
		{name: "org B's token on org A's connector", connector: "org-a", reason: verifyReasonSignature, token: func(t *testing.T) string {
			return sign(t, orgBKey, "JWT", baseClaims(idpB.srv.URL, start))
		}},
		{name: "org B's token on org B's connector", connector: "org-b", token: func(t *testing.T) string {
			return sign(t, orgBKey, "JWT", baseClaims(idpB.srv.URL, start))
		}},
		{name: "discovery issuer mismatch", connector: "liar", reason: verifyReasonIssuerUnreachable, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", baseClaims(liar.srv.URL, start))
		}},
		{name: "HS256 keyed with the public key", connector: "org-a", reason: verifyReasonAlg, token: func(t *testing.T) string {
			return signHS256WithPublicKey(t, &rsa2048.PublicKey, "k1", with(noop))
		}},
		{name: "alg none", connector: "org-a", reason: verifyReasonAlg, token: func(t *testing.T) string {
			return b64(map[string]string{"alg": "none", "typ": "JWT"}) + "." + b64(with(noop)) + "."
		}},
		{name: "1024-bit RSA key", connector: "org-a", reason: verifyReasonWeakKey, token: func(t *testing.T) string {
			return sign(t, weak, "JWT", with(noop))
		}},
		{name: "typ secevent+jwt", connector: "org-a", reason: verifyReasonTyp, token: func(t *testing.T) string {
			return sign(t, k1, "secevent+jwt", with(noop))
		}},
		{name: "typ logout+jwt", connector: "org-a", reason: verifyReasonTyp, token: func(t *testing.T) string {
			return sign(t, k1, "logout+jwt", with(noop))
		}},
		{name: "17 KiB token", connector: "org-a", reason: verifyReasonSize, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(func(c claims) { c["pad"] = strings.Repeat("x", 17<<10) }))
		}},
		{name: "JWE (5 segments)", connector: "org-a", reason: verifyReasonMalformed, token: func(t *testing.T) string {
			return b64(map[string]string{"alg": "RSA-OAEP", "enc": "A256GCM"}) + ".a.b.c.d"
		}},
		{name: "not a JWT", connector: "org-a", reason: verifyReasonMalformed, token: func(t *testing.T) string {
			return "opaque-access-token"
		}},
		{name: "unknown connector", connector: "nope", reason: verifyReasonConnector, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(noop))
		}},
		{name: "non-oidc connector", connector: "saml", reason: verifyReasonConnector, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(noop))
		}},
		{name: "http issuer outside dev", connector: "org-a", secure: true, reason: verifyReasonConnector, token: func(t *testing.T) string {
			return sign(t, k1, "JWT", with(noop))
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			v, rec := newTestVerifier(conns, row.secure, &fakeClock{t: start})
			raw := row.token(t)
			a, err := v.Verify(context.Background(), row.connector, raw)
			if a.ConnectorID != row.connector {
				t.Errorf("ConnectorID = %q, want %q", a.ConnectorID, row.connector)
			}
			done, reasons := rec.snapshot()
			if row.reason == "" {
				if err != nil || a.Err != nil {
					t.Fatalf("Verify: %v (attempt err %v), want pass", err, a.Err)
				}
				if a.Subject == "" || len(a.Audience) == 0 || a.Expiry.IsZero() {
					t.Errorf("attempt missing verified claims: %+v", a)
				}
				if len(done) != 1 || done[0] != verifyOK || len(reasons) != 0 {
					t.Errorf("recorder: done %v reasons %v, want [ok] []", done, reasons)
				}
				return
			}
			if err == nil {
				t.Fatalf("Verify passed, want refusal for %s", row.reason)
			}
			if a.Err == nil {
				t.Errorf("attempt Err unset on failure")
			}
			if a.Subject != "" || a.Audience != nil || !a.Expiry.IsZero() {
				t.Errorf("failed attempt carries claims: %+v", a)
			}
			if len(done) != 1 || done[0] != verifyFail {
				t.Errorf("recorder done = %v, want [fail]", done)
			}
			if len(reasons) != 1 || reasons[0] != row.reason {
				t.Errorf("recorder reasons = %v, want [%s]", reasons, row.reason)
			}
			if strings.Contains(err.Error(), raw) {
				t.Errorf("error text carries the token")
			}
		})
	}

	// The host chooses which of these an agent token carries, so it must see
	// the upstream list as signed; a claim of another shape is no groups, not a
	// refused sign-in.
	t.Run("groups claim", func(t *testing.T) {
		for _, tc := range []struct {
			claim any
			want  []string
		}{
			{[]string{"reports-readers", "eng"}, []string{"reports-readers", "eng"}},
			{"reports-readers", nil},
			{nil, nil},
		} {
			v, _ := newTestVerifier(conns, false, &fakeClock{t: start})
			a, err := v.Verify(context.Background(), "org-a", sign(t, k1, "JWT", with(func(c claims) {
				if tc.claim != nil {
					c["groups"] = tc.claim
				}
			})))
			if err != nil {
				t.Fatalf("groups %v: Verify: %v", tc.claim, err)
			}
			if !slices.Equal(a.Groups, tc.want) {
				t.Errorf("groups %v: attempt carries %v, want %v", tc.claim, a.Groups, tc.want)
			}
		}
	})

	// A directory lookup keyed on an address the IdP has not verified would
	// look up whoever the token says it is.
	t.Run("email only when verified", func(t *testing.T) {
		for verified, want := range map[bool]string{true: "svc@org-a.example", false: ""} {
			v, _ := newTestVerifier(conns, false, &fakeClock{t: start})
			a, err := v.Verify(context.Background(), "org-a", sign(t, k1, "JWT", with(func(c claims) {
				c["email"], c["email_verified"] = "svc@org-a.example", verified
			})))
			if err != nil {
				t.Fatal(err)
			}
			if a.Email != want {
				t.Errorf("email_verified=%v: attempt carries %q, want %q", verified, a.Email, want)
			}
		}
	})

	// Not parallel: safedial is a package global the fork's client reads.
	t.Run("private-IP issuer refused under safedial", func(t *testing.T) {
		prev := httpclient.DialControl
		httpclient.DialControl = refusePrivate
		t.Cleanup(func() { httpclient.DialControl = prev })
		v, rec := newTestVerifier(conns, false, &fakeClock{t: start})
		_, err := v.Verify(context.Background(), "org-a", sign(t, k1, "JWT", with(noop)))
		if err == nil {
			t.Fatal("Verify passed against a loopback issuer under safedial")
		}
		if _, reasons := rec.snapshot(); len(reasons) != 1 || reasons[0] != verifyReasonIssuerUnreachable {
			t.Errorf("reasons = %v, want [issuer_unreachable]", reasons)
		}
	})
}

// refusePrivate stands in for the host's safedial, which the identity module
// cannot import.
func refusePrivate(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return fmt.Errorf("safedial: %s is not a public address", host)
	}
	return nil
}

func TestWorkloadKeySet(t *testing.T) {
	testKeys(t)
	k1 := testKey{alg: jose.RS256, priv: rsa2048, kid: "k1"}
	k2 := testKey{alg: jose.ES256, priv: ecP256, kid: "k2"}

	t.Run("made-up kids refetch at most once a minute", func(t *testing.T) {
		idp := newTestIssuer(t, k1.jwk())
		conns, add := newTestConnectors(t)
		add("org-a", "oidc", map[string]any{"issuer": idp.srv.URL})
		clk := &fakeClock{t: time.Now()}
		v, rec := newTestVerifier(conns, false, clk)

		var wg sync.WaitGroup
		for i := range 100 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				k := testKey{alg: jose.RS256, priv: rsa2048, kid: fmt.Sprintf("made-up-%d", i)}
				if _, err := v.Verify(context.Background(), "org-a", sign(t, k, "JWT", baseClaims(idp.srv.URL, clk.Now()))); err == nil {
					t.Error("made-up kid verified")
				}
			}()
		}
		wg.Wait()
		if n := idp.jwksFetch.Load(); n != 1 {
			t.Errorf("JWKS fetches = %d, want 1", n)
		}
		if n := rec.jwksCount(jwksRateLimited); n < 99 {
			t.Errorf("rate_limited = %d, want >= 99", n)
		}
		if n := rec.jwksTriggered(jwksOK, jwksFirst); n != 1 {
			t.Errorf("jwks{ok,first} = %d, want 1", n)
		}
		_, reasons := rec.snapshot()
		for _, r := range reasons {
			if r != verifyReasonSignature {
				t.Fatalf("reason %s, want signature", r)
			}
		}

		clk.Advance(61 * time.Second)
		k := testKey{alg: jose.RS256, priv: rsa2048, kid: "made-up-late"}
		_, _ = v.Verify(context.Background(), "org-a", sign(t, k, "JWT", baseClaims(idp.srv.URL, clk.Now())))
		if n := idp.jwksFetch.Load(); n != 2 {
			t.Errorf("JWKS fetches after a minute = %d, want 2", n)
		}
		if n := rec.jwksTriggered(jwksOK, jwksUnknownKid); n != 1 {
			t.Errorf("jwks{ok,unknown_kid} = %d, want 1", n)
		}
	})

	t.Run("a key added upstream verifies after one refetch", func(t *testing.T) {
		idp := newTestIssuer(t, k1.jwk())
		conns, add := newTestConnectors(t)
		add("org-a", "oidc", map[string]any{"issuer": idp.srv.URL})
		clk := &fakeClock{t: time.Now()}
		v, _ := newTestVerifier(conns, false, clk)
		if _, err := v.Verify(context.Background(), "org-a", sign(t, k1, "JWT", baseClaims(idp.srv.URL, clk.Now()))); err != nil {
			t.Fatal(err)
		}
		idp.set(func(ti *oidcTestIssuer) { ti.keys = []jose.JSONWebKey{k1.jwk(), k2.jwk()} })
		clk.Advance(61 * time.Second)
		if _, err := v.Verify(context.Background(), "org-a", sign(t, k2, "JWT", baseClaims(idp.srv.URL, clk.Now()))); err != nil {
			t.Fatalf("rotated-in key: %v", err)
		}
	})

	t.Run("lifetime from Cache-Control", func(t *testing.T) {
		for _, c := range []struct {
			header string
			want   time.Duration
		}{
			{"", time.Hour},
			{"public", time.Hour},
			{"max-age=10", 5 * time.Minute},
			{"public, max-age=600", 10 * time.Minute},
			{"max-age=1000000000", 24 * time.Hour},
			{"max-age=99999999999999999999", 24 * time.Hour},
			{"max-age=-5", time.Hour},
			{"max-age=junk", time.Hour},
		} {
			if got := jwksLifetime(c.header); got != c.want {
				t.Errorf("jwksLifetime(%q) = %v, want %v", c.header, got, c.want)
			}
		}
	})

	t.Run("a removed key stops verifying once max-age passes", func(t *testing.T) {
		idp := newTestIssuer(t, k1.jwk())
		idp.set(func(ti *oidcTestIssuer) { ti.cacheCtl = "max-age=600" })
		conns, add := newTestConnectors(t)
		add("org-a", "oidc", map[string]any{"issuer": idp.srv.URL})
		clk := &fakeClock{t: time.Now()}
		v, rec := newTestVerifier(conns, false, clk)
		verify := func() error {
			_, err := v.Verify(context.Background(), "org-a", sign(t, k1, "JWT", baseClaims(idp.srv.URL, clk.Now())))
			return err
		}
		if err := verify(); err != nil {
			t.Fatal(err)
		}
		idp.set(func(ti *oidcTestIssuer) { ti.keys = []jose.JSONWebKey{k2.jwk()} })
		clk.Advance(9 * time.Minute)
		if err := verify(); err != nil {
			t.Fatalf("cached key refused before max-age: %v", err)
		}
		clk.Advance(61 * time.Second)
		if err := verify(); err == nil {
			t.Fatal("removed key still verifies after max-age")
		}
		if n := rec.jwksTriggered(jwksOK, jwksExpired); n != 1 {
			t.Errorf("jwks{ok,expired} = %d, want 1", n)
		}
	})

	t.Run("a fetch error is not cached", func(t *testing.T) {
		idp := newTestIssuer(t, k1.jwk())
		idp.set(func(ti *oidcTestIssuer) { ti.fail = true })
		conns, add := newTestConnectors(t)
		add("org-a", "oidc", map[string]any{"issuer": idp.srv.URL})
		clk := &fakeClock{t: time.Now()}
		v, rec := newTestVerifier(conns, false, clk)
		verify := func() error {
			_, err := v.Verify(context.Background(), "org-a", sign(t, k1, "JWT", baseClaims(idp.srv.URL, clk.Now())))
			return err
		}
		if err := verify(); err == nil {
			t.Fatal("verified with the issuer down")
		}
		if _, reasons := rec.snapshot(); len(reasons) != 1 || reasons[0] != verifyReasonIssuerUnreachable {
			t.Errorf("reasons = %v, want [issuer_unreachable]", reasons)
		}
		if n := rec.jwksTriggered(jwksError, jwksFirst); n != 1 {
			t.Errorf("jwks{error,first} = %d, want 1", n)
		}
		idp.set(func(ti *oidcTestIssuer) { ti.fail = false })
		clk.Advance(61 * time.Second)
		if err := verify(); err != nil {
			t.Fatalf("issuer back up, still refused: %v", err)
		}
	})

	t.Run("weak keys are dropped", func(t *testing.T) {
		p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name string
			key  any
			want bool
		}{
			{"RSA 2048", &rsa2048.PublicKey, true},
			{"RSA 1024", &rsa1024.PublicKey, false},
			{"P-256", &ecP256.PublicKey, true},
			{"P-224", &p224.PublicKey, false},
			{"Ed25519", edKey.Public(), true},
			{"symmetric", []byte("secret-secret-secret-secret-1234"), false},
		} {
			if got := strongKey(c.key); got != c.want {
				t.Errorf("%s: strongKey = %v, want %v", c.name, got, c.want)
			}
		}
	})
}

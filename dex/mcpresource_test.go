package dex

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/ArmornetIO/axa/authn"
)

func mcpToken(t *testing.T, aud string) (string, *oidc.IDTokenVerifier) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://broker.test/dex"
	payload, _ := json.Marshal(map[string]any{"iss": issuer, "sub": "person-1", "aud": aud, "exp": time.Now().Add(time.Hour).Unix()})
	signing := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signing))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	v := oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}}, &oidc.Config{SkipClientIDCheck: true})
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), v
}

// A token bound to one tenant's endpoint opens that endpoint and nothing else.
func TestMCPResourceServerBindsTokenToItsEndpoint(t *testing.T) {
	base := MCPResourceBase("https://broker.test/dex", "/mcp/")
	tok, v := mcpToken(t, base+"org-a")
	s := &MCPResourceServer{Verifier: v, Base: base, Scope: "mcp:use"}
	at := func(path string) (authn.Claims, error) {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		return s.Authenticate(t.Context(), r)
	}
	c, err := at("/mcp/org-a")
	if err != nil || c.OrgID() != "org-a" || c.(interface{ Scopes() []string }).Scopes()[0] != "mcp:use" {
		t.Fatalf("own endpoint: %v %v", c, err)
	}
	for _, path := range []string{"/mcp/org-b", "/mcp/org-a/extra"} {
		if _, err := at(path); !errors.Is(err, authn.ErrUnauthorized) {
			t.Errorf("%s: %v, want a final refusal", path, err)
		}
	}
	// Off the endpoints the token is someone else's business.
	if _, err := at("/api/risks"); !errors.Is(err, authn.ErrNoCredential) {
		t.Errorf("/api/risks: %v, want ErrNoCredential", err)
	}
}

func TestMCPResourceServerTenantAndChallenge(t *testing.T) {
	s := MCPResourceServer{Base: MCPResourceBase("https://broker.test/dex", "/mcp/")}
	for uri, want := range map[string]string{
		"https://broker.test/mcp/org-a":   "org-a",
		"https://broker.test/mcp/":        "",
		"https://broker.test/mcp/org-a/x": "",
		"https://evil.test/mcp/org-a":     "",
	} {
		if got := s.Tenant(uri); got != want {
			t.Errorf("Tenant(%s) = %q, want %q", uri, got, want)
		}
	}
	h := http.Header{}
	s.Challenge(h, "/mcp/org-a")
	if got := h.Get("WWW-Authenticate"); got != `Bearer resource_metadata="https://broker.test/.well-known/oauth-protected-resource/mcp/org-a"` {
		t.Errorf("challenge = %s", got)
	}
	h = http.Header{}
	s.Challenge(h, "/api/risks")
	if h.Get("WWW-Authenticate") != "" {
		t.Error("challenged a path that is no endpoint")
	}
}

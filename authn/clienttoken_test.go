package authn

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
	"github.com/stretchr/testify/require"
)

// signedFor is an RS256 JWT for sub with audience aud, and its verifier.
func signedFor(t *testing.T, sub, aud string) (string, *oidc.IDTokenVerifier) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	const issuer = "https://dex.test"
	payload, err := json.Marshal(map[string]any{
		"iss": issuer, "sub": sub, "aud": aud, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	signing := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) +
		"." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	require.NoError(t, err)
	v := oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&key.PublicKey}},
		&oidc.Config{SkipClientIDCheck: true})
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), v
}

func TestClientTokenProvider(t *testing.T) {
	tok, v := signedFor(t, "person-1", "my-cli")
	p := &ClientTokenProvider{Verifier: v, ClientID: "my-cli", OrgHeader: "X-Org"}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+tok)

	c, err := p.Authenticate(t.Context(), r)
	require.NoError(t, err)
	require.Equal(t, "person-1", c.Subject())
	require.Empty(t, c.OrgID(), "no pick, no org")

	r.Header.Set("X-Org", "org-2")
	c, err = p.Authenticate(t.Context(), r)
	require.NoError(t, err)
	require.Equal(t, "org-2", c.OrgID())

	// Another client's token verified, so it is refused rather than passed on.
	other := &ClientTokenProvider{Verifier: v, ClientID: "someone-else"}
	_, err = other.Authenticate(t.Context(), r)
	require.True(t, errors.Is(err, ErrUnauthorized), "got %v", err)

	// Not a JWT: someone else's credential.
	r.Header.Set("Authorization", "Bearer anet_user_xyz")
	_, err = p.Authenticate(t.Context(), r)
	require.ErrorIs(t, err, ErrNoCredential)
}

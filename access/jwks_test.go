package access

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestMintClaimsVerifiesAgainstJWKS(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_800_000_000, 0)
	org := NewKeySet("https://armornet.io/access/o1", "k1", priv, nil)
	tok, _, err := org.MintClaims(Claims{
		Subject: "u1", Audience: "wiki-acme.armornet.ai", Email: "a@example.com", Org: "o1",
		Groups: []string{"finance"}, Issuer: "forged", Expiry: 1 << 40,
	}, MaxTTL, now)
	if err != nil {
		t.Fatal(err)
	}

	// Verify the way an app would: only the published JWKS and the stdlib.
	var set struct {
		Keys []struct{ Kty, Crv, Kid, X, Alg string } `json:"keys"`
	}
	body, _ := org.JWKS()
	if err := json.Unmarshal(body, &set); err != nil || len(set.Keys) != 1 {
		t.Fatalf("jwks %s: %v", body, err)
	}
	k := set.Keys[0]
	if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Alg != "EdDSA" || k.Kid != "k1" {
		t.Fatalf("jwk %+v", k)
	}
	x, _ := base64.RawURLEncoding.DecodeString(k.X)
	parts := strings.Split(tok, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if !ed25519.Verify(ed25519.PublicKey(x), []byte(parts[0]+"."+parts[1]), sig) {
		t.Fatal("token does not verify against the published key")
	}

	c, err := org.Verify(tok, "wiki-acme.armornet.ai", now)
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://armornet.io/access/o1" || c.Email != "a@example.com" || c.Org != "o1" || len(c.Groups) != 1 {
		t.Fatalf("claims %+v: caller-supplied issuer or times must be overwritten", c)
	}
	if c.Expiry-c.IssuedAt != int64(MaxTTL/time.Second) {
		t.Fatalf("lifetime %d", c.Expiry-c.IssuedAt)
	}
}

func TestOneOrgsTokenFailsAtAnother(t *testing.T) {
	_, a, _ := ed25519.GenerateKey(nil)
	_, b, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_800_000_000, 0)
	orgA := NewKeySet("https://armornet.io/access/a", "k", a, nil)
	orgB := NewKeySet("https://armornet.io/access/b", "k", b, nil)
	tok, _, _ := orgA.MintClaims(Claims{Subject: "u", Audience: "app"}, time.Minute, now)
	if _, err := orgB.Verify(tok, "app", now); err == nil {
		t.Fatal("org A's token verified under org B's set")
	}
	// Same key material, different issuer: still refused.
	sameKey := NewKeySet("https://armornet.io/access/b", "k", a, nil)
	if _, err := sameKey.Verify(tok, "app", now); err == nil {
		t.Fatal("token verified under another org's issuer")
	}
}

func TestDefaultIssuerUnchanged(t *testing.T) {
	ks, err := ParseKeySet("k:"+base64.StdEncoding.EncodeToString(make([]byte, ed25519.SeedSize)), "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	tok, _, _ := ks.Mint("u", "god", "src", time.Minute, now)
	c, err := ks.Verify(tok, "god", now)
	if err != nil || c.Issuer != Issuer || c.Source != "src" {
		t.Fatalf("claims %+v err %v", c, err)
	}
}

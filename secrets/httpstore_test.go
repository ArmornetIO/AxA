package secrets

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeServer is a TLS server whose value paths count as reads; each List test
// asserts the count stays zero.
type fakeServer struct {
	*httptest.Server
	reads atomic.Int32
}

func newFakeServer(t *testing.T, h func(f *fakeServer, w http.ResponseWriter, r *http.Request)) *fakeServer {
	t.Helper()
	f := &fakeServer{}
	f.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h(f, w, r) }))
	t.Cleanup(f.Close)
	return f
}

func writeJSON(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func tokenFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte("sa-jwt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func static(tok string) TokenFunc { return func(context.Context) (string, error) { return tok, nil } }

func TestHTTPSOnly(t *testing.T) {
	for _, addr := range []string{"http://vault.acme", "https://u:p@vault.acme", "https://vault.acme?x=1", "vault.acme"} {
		if _, err := NewVaultStore(VaultStoreConfig{Address: addr, AuthMount: "kubernetes", Role: "r", Mount: "secret", TokenPath: "/t"}); err == nil {
			t.Errorf("vault accepted address %q", addr)
		}
	}
}

func TestVaultStore(t *testing.T) {
	var logins atomic.Int32
	f := newFakeServer(t, func(f *fakeServer, w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/auth/kubernetes/login":
			var in map[string]string
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["jwt"] != "sa-jwt" || in["role"] != "relay" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			logins.Add(1)
			writeJSON(w, map[string]any{"auth": map[string]any{"client_token": "vt", "lease_duration": 3600}})
		case r.Header.Get("X-Vault-Token") != "vt":
			w.WriteHeader(http.StatusForbidden)
		case strings.HasPrefix(r.URL.Path, "/v1/secret/data/"):
			f.reads.Add(1)
			writeJSON(w, map[string]any{"data": map[string]any{"data": map[string]any{"api_key": "sk_live"}}})
		case r.URL.Path == "/v1/secret/metadata/" && r.URL.Query().Get("list") == "true":
			writeJSON(w, map[string]any{"data": map[string]any{"keys": []string{"payments/", "slack"}}})
		case r.URL.Path == "/v1/secret/metadata/payments/" && r.URL.Query().Get("list") == "true":
			writeJSON(w, map[string]any{"data": map[string]any{"keys": []string{"stripe"}}})
		case strings.HasPrefix(r.URL.Path, "/v1/secret/metadata/"):
			writeJSON(w, map[string]any{"data": map[string]any{"updated_time": "2026-05-01T00:00:00Z",
				"custom_metadata": map[string]string{"armornet-vendor": "stripe", "owner": "free text"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	s, err := NewVaultStore(VaultStoreConfig{Address: f.URL, AuthMount: "kubernetes", Role: "relay", Mount: "secret", TokenPath: tokenFile(t), Client: f.Client()})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.List(context.Background())
	if err != nil || len(got) != 2 || got[0].Location != "payments/stripe" || got[1].Location != "slack" {
		t.Fatalf("List = %+v, %v", got, err)
	}
	if got[0].Tags["armornet-vendor"] != "stripe" || got[0].Tags["owner"] != "" || got[0].Changed.IsZero() {
		t.Errorf("entry = %+v", got[0])
	}
	if f.reads.Load() != 0 {
		t.Fatal("List touched a data path")
	}
	v, err := s.Read(context.Background(), "payments/stripe#api_key")
	if err != nil || string(v) != "sk_live" {
		t.Fatalf("Read = %q, %v", v, err)
	}
	if _, err := s.Read(context.Background(), "payments/stripe#missing"); !errors.Is(err, ErrNotReadable) {
		t.Errorf("missing field err = %v", err)
	}
	if logins.Load() != 1 {
		t.Errorf("logins = %d, want the session reused", logins.Load())
	}
}

func TestConjurStore(t *testing.T) {
	f := newFakeServer(t, func(f *fakeServer, w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/authn-jwt/k8s/acme/authenticate":
			_, _ = w.Write([]byte("Y29uanVyLXRva2Vu"))
		case r.Header.Get("Authorization") != `Token token="Y29uanVyLXRva2Vu"`:
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasPrefix(r.URL.Path, "/secrets/"):
			f.reads.Add(1)
			_, _ = w.Write([]byte("sk_live"))
		case r.URL.Path == "/resources/acme":
			writeJSON(w, []map[string]any{
				{"id": "acme:variable:prod/stripe", "created_at": "2026-01-01T00:00:00Z", "annotations": []map[string]string{{"name": "armornet-vendor", "value": "stripe"}}},
				{"id": "acme:variable:prod/slack"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	s, err := NewConjurStore(ConjurStoreConfig{Address: f.URL, Account: "acme", ServiceID: "k8s", TokenPath: tokenFile(t), Client: f.Client()})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.List(context.Background())
	if err != nil || len(got) != 2 || got[0].Location != "prod/stripe" || got[0].Tags["armornet-vendor"] != "stripe" {
		t.Fatalf("List = %+v, %v", got, err)
	}
	if f.reads.Load() != 0 {
		t.Fatal("List read a value")
	}
	if v, err := s.Read(context.Background(), "prod/stripe"); err != nil || string(v) != "sk_live" {
		t.Fatalf("Read = %q, %v", v, err)
	}
}

func TestOnePasswordStore(t *testing.T) {
	const vault, item = "abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba"
	f := newFakeServer(t, func(f *fakeServer, w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "Bearer op-token":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/v1/vaults/"+vault+"/items":
			writeJSON(w, []map[string]any{{"id": item, "title": "Stripe", "tags": []string{"payments"}, "updatedAt": "2026-04-01T00:00:00Z"}})
		case r.URL.Path == "/v1/vaults/"+vault+"/items/"+item:
			f.reads.Add(1)
			writeJSON(w, map[string]any{"fields": []map[string]string{{"id": "f1", "label": "credential", "value": "sk_live"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	s, err := NewOnePasswordStore(OnePasswordStoreConfig{Address: f.URL, Token: static("op-token"), Vaults: []string{vault}, Client: f.Client()})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.List(context.Background())
	if err != nil || len(got) != 1 || got[0].Location != vault+"/"+item || got[0].Tags["title"] != "Stripe" {
		t.Fatalf("List = %+v, %v", got, err)
	}
	if f.reads.Load() != 0 {
		t.Fatal("List fetched an item's fields")
	}
	if v, err := s.Read(context.Background(), vault+"/"+item+"/credential"); err != nil || string(v) != "sk_live" {
		t.Fatalf("Read = %q, %v", v, err)
	}
	bad, _ := NewOnePasswordStore(OnePasswordStoreConfig{Address: f.URL, Token: static("wrong"), Vaults: []string{vault}, Client: f.Client()})
	if _, err := bad.List(context.Background()); !errors.Is(err, ErrListDenied) {
		t.Errorf("denied List err = %v, want ErrListDenied", err)
	}
}

func TestDopplerStore(t *testing.T) {
	f := newFakeServer(t, func(f *fakeServer, w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") != "Bearer dp.st.x":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/v3/configs/config/secrets/names":
			writeJSON(w, map[string]any{"names": []string{"STRIPE_KEY", "DOPPLER_PROJECT"}})
		case r.URL.Path == "/v3/configs/config/secret":
			f.reads.Add(1)
			writeJSON(w, map[string]any{"value": map[string]string{"raw": "sk_live"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	s, err := NewDopplerStore(DopplerStoreConfig{API: f.URL, Token: static("dp.st.x"), Configs: []string{"billing/prd"}, Client: f.Client()})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.List(context.Background())
	if err != nil || len(got) != 1 || got[0].Location != "billing/prd/STRIPE_KEY" {
		t.Fatalf("List = %+v, %v", got, err)
	}
	if f.reads.Load() != 0 {
		t.Fatal("List read a value")
	}
	if v, err := s.Read(context.Background(), "billing/prd/STRIPE_KEY"); err != nil || string(v) != "sk_live" {
		t.Fatalf("Read = %q, %v", v, err)
	}
}

func TestInfisicalStore(t *testing.T) {
	f := newFakeServer(t, func(f *fakeServer, w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/auth/kubernetes-auth/login":
			writeJSON(w, map[string]any{"accessToken": "inf", "expiresIn": 600})
		case r.Header.Get("Authorization") != "Bearer inf":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/v3/secrets/raw":
			if r.URL.Query().Get("viewSecretValue") != "false" {
				f.reads.Add(1)
			}
			writeJSON(w, map[string]any{"secrets": []map[string]any{
				{"secretKey": "STRIPE_KEY", "secretPath": "/payments", "secretValue": "<hidden-by-infisical>", "tags": []map[string]string{{"slug": "vendor-stripe"}}},
				{"secretKey": "SLACK", "secretPath": "/"},
			}})
		case strings.HasPrefix(r.URL.Path, "/api/v3/secrets/raw/"):
			f.reads.Add(1)
			writeJSON(w, map[string]any{"secret": map[string]string{"secretValue": "sk_live"}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	s, err := NewInfisicalStore(InfisicalStoreConfig{Address: f.URL, Kubernetes: true, IdentityID: "id-1", TokenPath: tokenFile(t),
		Environments: []string{"proj-1/prod"}, Client: f.Client()})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.List(context.Background())
	if err != nil || len(got) != 2 || got[0].Location != "proj-1/prod/payments/STRIPE_KEY" || got[1].Location != "proj-1/prod/SLACK" {
		t.Fatalf("List = %+v, %v", got, err)
	}
	if f.reads.Load() != 0 {
		t.Fatal("List asked for values")
	}
	if v, err := s.Read(context.Background(), "proj-1/prod/payments/STRIPE_KEY"); err != nil || string(v) != "sk_live" {
		t.Fatalf("Read = %q, %v", v, err)
	}
}

// encString builds a type 2 EncString the way Bitwarden's clients do, so the
// test checks decrypt against an independent encryption, not itself.
func encString(t *testing.T, k symKey, plain []byte) string {
	t.Helper()
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	buf := append(append([]byte{}, plain...), make([]byte, pad)...)
	for i := len(plain); i < len(buf); i++ {
		buf[i] = byte(pad)
	}
	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(iv)
	block, _ := aes.NewCipher(k.enc)
	ct := make([]byte, len(buf))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, buf)
	m := hmac.New(sha256.New, k.mac)
	m.Write(iv)
	m.Write(ct)
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(ct) + "|" + b64(m.Sum(nil))
}

func TestBitwardenStore(t *testing.T) {
	seed := make([]byte, 16)
	_, _ = rand.Read(seed)
	orgKeyBytes := make([]byte, 64)
	_, _ = rand.Read(orgKeyBytes)
	orgKey := symKey{enc: orgKeyBytes[:32], mac: orgKeyBytes[32:]}
	tk, err := tokenKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]string{"encryptionKey": base64.StdEncoding.EncodeToString(orgKeyBytes)})
	const id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

	f := newFakeServer(t, func(f *fakeServer, w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/identity/connect/token":
			_ = r.ParseForm()
			if r.PostForm.Get("client_id") != "client" || r.PostForm.Get("client_secret") != "secret" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			writeJSON(w, map[string]any{"access_token": "bw", "expires_in": 3600, "encrypted_payload": encString(t, tk, payload)})
		case r.Header.Get("Authorization") != "Bearer bw":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/organizations/org-1/secrets":
			writeJSON(w, map[string]any{"secrets": []map[string]any{{"id": id, "key": encString(t, orgKey, []byte("STRIPE_KEY"))}}})
		case r.URL.Path == "/api/secrets/"+id:
			f.reads.Add(1)
			writeJSON(w, map[string]any{"value": encString(t, orgKey, []byte("sk_live"))})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	token := "0.client.secret:" + base64.StdEncoding.EncodeToString(seed)
	s, err := NewBitwardenStore(BitwardenStoreConfig{Address: f.URL, Token: static(token), Organization: "org-1", Client: f.Client()})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.List(context.Background())
	if err != nil || len(got) != 1 || got[0].Location != id || got[0].Tags["name"] != "STRIPE_KEY" {
		t.Fatalf("List = %+v, %v", got, err)
	}
	if f.reads.Load() != 0 {
		t.Fatal("List read a value")
	}
	if v, err := s.Read(context.Background(), id); err != nil || string(v) != "sk_live" {
		t.Fatalf("Read = %q, %v", v, err)
	}
}

func TestBitwardenDecryptRejectsTampering(t *testing.T) {
	kb := make([]byte, 64)
	_, _ = rand.Read(kb)
	k := symKey{enc: kb[:32], mac: kb[32:]}
	s := encString(t, k, []byte("v"))
	tampered := s[:len(s)-4] + "AAA="
	if _, err := decrypt(k, tampered); err == nil {
		t.Fatal("decrypt accepted a bad MAC")
	}
	if _, err := decrypt(k, "0."+s[2:]); err == nil {
		t.Fatal("decrypt accepted an unsupported type")
	}
}

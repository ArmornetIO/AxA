package secrets

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	callerToken = "caller-token-SECRET"
	relayToken  = "relay-token"
	audience    = "secrets-relay"
)

// fakeAPI answers TokenReview with status, after checking the request is one
// the real API server would accept from the relay.
func fakeAPI(t *testing.T, code int, status map[string]any) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != reviewPath {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+relayToken {
			t.Errorf("Authorization = %q, want the relay's own token", got)
		}
		var tr tokenReview
		if err := json.NewDecoder(r.Body).Decode(&tr); err != nil {
			t.Errorf("decode: %v", err)
		}
		if tr.Kind != "TokenReview" || tr.APIVersion != "authentication.k8s.io/v1" {
			t.Errorf("kind %q apiVersion %q", tr.Kind, tr.APIVersion)
		}
		if tr.Spec.Token != callerToken || len(tr.Spec.Audiences) != 1 || tr.Spec.Audiences[0] != audience {
			t.Errorf("spec = %+v", tr.Spec)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "TokenReview", "status": status})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// newVerifier pins the fake server's certificate through CAPath, so the test
// covers the client the relay really builds.
func newVerifier(t *testing.T, srv *httptest.Server) Verifier {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	v, err := NewKubeVerifier(KubeConfig{
		Server:    srv.URL,
		TokenPath: writeFile(t, "token", []byte(relayToken+"\n")),
		CAPath:    writeFile(t, "ca.crt", ca),
		Audience:  audience,
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func authenticated(user string, auds ...string) map[string]any {
	return map[string]any{
		"authenticated": true,
		"audiences":     auds,
		"user": map[string]any{
			"username": user,
			"extra":    map[string][]string{podNameKey: {"billing-7d9f-abcde"}},
		},
	}
}

func TestKubeVerifierAccepts(t *testing.T) {
	srv, _ := fakeAPI(t, http.StatusCreated, authenticated("system:serviceaccount:billing:api", audience))
	c, err := newVerifier(t, srv).Verify(context.Background(), callerToken)
	if err != nil {
		t.Fatal(err)
	}
	want := Caller{Kind: Workload, Subject: "ns/billing/sa/api", Pod: "billing-7d9f-abcde"}
	if c != want {
		t.Fatalf("Caller = %+v, want %+v", c, want)
	}
}

func TestKubeVerifierRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		code    int
		status  map[string]any
		retries bool
	}{
		"not authenticated":  {code: 201, status: map[string]any{"authenticated": false}},
		"wrong audience":     {code: 201, status: authenticated("system:serviceaccount:billing:api", "other")},
		"no audience":        {code: 201, status: authenticated("system:serviceaccount:billing:api")},
		"user, not an SA":    {code: 201, status: authenticated("alice@example.com", audience)},
		"SA missing name":    {code: 201, status: authenticated("system:serviceaccount:billing:", audience)},
		"SA extra separator": {code: 201, status: authenticated("system:serviceaccount:billing:api:x", audience)},
		"SA slash in name":   {code: 201, status: authenticated("system:serviceaccount:billing:a/sa/b", audience)},
		"not bound to a pod": {code: 201, status: map[string]any{"authenticated": true, "audiences": []string{audience},
			"user": map[string]any{"username": "system:serviceaccount:billing:api"}}},
		"API forbids relay": {code: 403, status: authenticated("system:serviceaccount:billing:api", audience), retries: true},
		"API error":         {code: 500, retries: true},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := fakeAPI(t, tc.code, tc.status)
			_, err := newVerifier(t, srv).Verify(context.Background(), callerToken)
			if err == nil {
				t.Fatal("verified")
			}
			if errors.Is(err, ErrUnavailable) != tc.retries {
				t.Errorf("err = %v, want retryable %v", err, tc.retries)
			}
			if strings.Contains(err.Error(), callerToken) {
				t.Errorf("token in error: %v", err)
			}
		})
	}
}

func TestKubeVerifierEmptyTokenSkipsAPI(t *testing.T) {
	srv, calls := fakeAPI(t, 201, authenticated("system:serviceaccount:billing:api", audience))
	if _, err := newVerifier(t, srv).Verify(context.Background(), ""); !errors.Is(err, errBadToken) {
		t.Fatalf("err = %v, want refused", err)
	}
	if calls.Load() != 0 {
		t.Fatal("empty token reached the API")
	}
}

func TestKubeVerifierUnreachable(t *testing.T) {
	srv, _ := fakeAPI(t, 201, nil)
	v := newVerifier(t, srv)
	srv.Close()
	if _, err := v.Verify(context.Background(), callerToken); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestKubeVerifierRejectsUntrustedServer(t *testing.T) {
	srv, _ := fakeAPI(t, 201, authenticated("system:serviceaccount:billing:api", audience))
	// Every httptest server shares one certificate, so the other CA is minted.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	v, err := NewKubeVerifier(KubeConfig{
		Server: srv.URL, TokenPath: writeFile(t, "token", []byte(relayToken)),
		CAPath: writeFile(t, "ca.crt", ca), Audience: audience,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), callerToken); err == nil {
		t.Fatal("verified against a server outside the pinned CA")
	}
}

func TestNewKubeVerifierValidates(t *testing.T) {
	tok := writeFile(t, "token", []byte(relayToken))
	ca := writeFile(t, "ca.crt", []byte("not a certificate"))
	for name, cfg := range map[string]KubeConfig{
		"no server":    {TokenPath: tok, Audience: audience, Client: http.DefaultClient},
		"plain http":   {Server: "http://kubernetes.default.svc", TokenPath: tok, Audience: audience, Client: http.DefaultClient},
		"no token":     {Server: "https://k", Audience: audience, Client: http.DefaultClient},
		"no audience":  {Server: "https://k", TokenPath: tok, Client: http.DefaultClient},
		"no CA":        {Server: "https://k", TokenPath: tok, Audience: audience},
		"missing CA":   {Server: "https://k", TokenPath: tok, Audience: audience, CAPath: filepath.Join(t.TempDir(), "none")},
		"CA not a PEM": {Server: "https://k", TokenPath: tok, Audience: audience, CAPath: ca},
	} {
		if _, err := NewKubeVerifier(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

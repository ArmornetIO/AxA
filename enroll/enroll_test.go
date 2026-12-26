package enroll

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ArmornetIO/axa/authn/deviceauth"
)

// memStore mirrors pgstore.EnrollmentStore's SQL, and keeps every byte it was
// handed so a test can look for plaintext.
type memStore struct {
	mu     sync.Mutex
	rows   map[string]*memRow
	handed [][]byte
}

type memRow struct {
	Row
	org string
}

func (m *memStore) live(r *memRow) bool { return r.ExpiresAt.After(time.Now()) }

func (m *memStore) Insert(_ context.Context, r Row) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string]*memRow{}
	}
	m.rows[r.ID] = &memRow{Row: r}
	m.handed = append(m.handed, []byte(r.ID), []byte(r.UserCode), r.Sealed)
	return nil
}

func (m *memStore) byCode(code string) *memRow {
	for _, r := range m.rows {
		if r.UserCode == code && r.org == "" && m.live(r) {
			return r
		}
	}
	return nil
}

func (m *memStore) Pending(_ context.Context, code string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.byCode(code); r != nil {
		return r.Sealed, true, nil
	}
	return nil, false, nil
}

func (m *memStore) Approve(_ context.Context, code, org string, sealed []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.byCode(code)
	if r == nil {
		return false, nil
	}
	r.org, r.Sealed = org, sealed
	m.handed = append(m.handed, sealed)
	return true, nil
}

func (m *memStore) Claim(_ context.Context, id string) ([]byte, ClaimState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[id]
	switch {
	case !ok || !m.live(r):
		return nil, Gone, nil
	case r.org == "":
		return nil, Pending, nil
	}
	delete(m.rows, id)
	return r.Sealed, Claimed, nil
}

// gcmSealer is a test ConfigSealer: AES-GCM with the nonce prepended.
type gcmSealer struct{ aead cipher.AEAD }

func newSealer(t *testing.T) gcmSealer {
	block, err := aes.NewCipher(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	aead, _ := cipher.NewGCM(block)
	return gcmSealer{aead}
}

func (g gcmSealer) Seal(p []byte) ([]byte, error) {
	nonce := make([]byte, g.aead.NonceSize())
	rand.Read(nonce)
	return g.aead.Seal(nonce, nonce, p, nil), nil
}

func (g gcmSealer) Open(b []byte) ([]byte, error) {
	n := g.aead.NonceSize()
	if len(b) < n {
		return nil, errors.New("short")
	}
	return g.aead.Open(nil, b[:n], b[n:], nil)
}

type fakeMinter struct {
	mu      sync.Mutex
	minted  []string
	revoked []string
}

func (f *fakeMinter) Mint(_ context.Context, org, name string) (Credentials, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := "agent:" + org + ":" + name
	f.minted = append(f.minted, id)
	return Credentials{ClientID: id, ClientSecret: "raw-secret-value"}, nil
}

func (f *fakeMinter) Revoke(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, id)
	return nil
}

type env struct {
	svc    *Service
	store  *memStore
	minter *fakeMinter
	srv    *httptest.Server
}

func newEnv(t *testing.T) *env {
	e := &env{store: &memStore{}, minter: &fakeMinter{}}
	var err error
	e.svc, err = New(Config{Store: e.store, Sealer: newSealer(t), Minter: e.minter, VerificationURI: "/approve"})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /enroll/device/code", e.svc.DeviceAuthorization)
	mux.HandleFunc("POST /enroll/token", e.svc.Token)
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) client(host string) *deviceauth.Client {
	return &deviceauth.Client{IssuerURL: e.srv.URL + "/enroll", Params: url.Values{"hostname": {host}}}
}

// The whole grant through the stock RFC 8628 client: start, approve, collect.
func TestDeviceFlowHandsOverCredentialsOnce(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := e.client("build-01")
	auth, err := c.Authorize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if auth.VerificationURIComplete != "/approve?code="+url.QueryEscape(auth.UserCode) {
		t.Errorf("verification_uri_complete = %q", auth.VerificationURIComplete)
	}
	if host, err := e.svc.Pending(ctx, strings.ToLower(auth.UserCode)); err != nil || host != "build-01" {
		t.Fatalf("Pending = %q, %v", host, err)
	}
	id, host, err := e.svc.Approve(ctx, auth.UserCode, "org-a")
	if err != nil || id != "agent:org-a:build-01" || host != "build-01" {
		t.Fatalf("Approve = %q %q %v", id, host, err)
	}
	var got Credentials
	if err := c.WaitJSON(ctx, auth, &got); err != nil {
		t.Fatal(err)
	}
	if got != (Credentials{ClientID: "agent:org-a:build-01", ClientSecret: "raw-secret-value"}) {
		t.Errorf("collected %+v", got)
	}
	if err := c.WaitJSON(ctx, auth, &got); !errors.Is(err, deviceauth.ErrExpired) {
		t.Errorf("second collect: %v, want ErrExpired", err)
	}
}

func TestApproveIsSingleUseAndRevokesTheLoser(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	auth, err := e.client("h").Authorize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Approve(ctx, auth.UserCode, "org-a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.Approve(ctx, auth.UserCode, "org-b"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second Approve: %v, want ErrNotFound", err)
	}
	// Lose the race after minting: the row vanishes between Pending and Approve.
	auth2, _ := e.client("h2").Authorize(ctx)
	e.svc.cfg.Store = racingStore{e.store}
	if _, _, err := e.svc.Approve(ctx, auth2.UserCode, "org-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("raced Approve: %v, want ErrNotFound", err)
	}
	if len(e.minter.revoked) != 1 || e.minter.revoked[0] != "agent:org-a:h2" {
		t.Errorf("revoked %v, want the raced client only", e.minter.revoked)
	}
}

type racingStore struct{ *memStore }

func (racingStore) Approve(context.Context, string, string, []byte) (bool, error) { return false, nil }

func TestPollReportsPendingThenUnknownAsExpired(t *testing.T) {
	e := newEnv(t)
	form := func(code string) url.Values {
		return url.Values{"grant_type": {GrantType}, "device_code": {code}}
	}
	auth, _ := e.client("h").Authorize(context.Background())
	for code, want := range map[string]string{auth.DeviceCode: "authorization_pending", "never-issued": "expired_token"} {
		res, err := http.PostForm(e.srv.URL+"/enroll/token", form(code))
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		b.ReadFrom(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusBadRequest || !strings.Contains(b.String(), want) {
			t.Errorf("%s: %d %s, want 400 %s", code, res.StatusCode, b.String(), want)
		}
	}
}

// The hostname is shown on the approval screen, so an anonymous caller must not
// be able to put arbitrary text there.
func TestHostileHostnameIsRefused(t *testing.T) {
	e := newEnv(t)
	for _, h := range []string{"", "a b", "<script>", "evil.com/approve?x", strings.Repeat("a", 254)} {
		if _, err := e.client(h).Authorize(context.Background()); err == nil {
			t.Errorf("Authorize(%q) succeeded", h)
		}
	}
	if len(e.store.rows) != 0 {
		t.Error("a refused hostname reached the store")
	}
}

// A dumped table must hold nothing usable: the id is the hash of the device
// code, and the hostname and credentials only ever reach the store sealed.
func TestNothingReachesTheStoreInPlaintext(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	auth, _ := e.client("build-host-01").Authorize(ctx)
	if _, _, err := e.svc.Approve(ctx, auth.UserCode, "org-A"); err != nil {
		t.Fatal(err)
	}
	for _, b := range e.store.handed {
		for _, plain := range []string{"build-host-01", "raw-secret-value", "agent:org-A", auth.DeviceCode} {
			if bytes.Contains(b, []byte(plain)) {
				t.Errorf("store was handed %q in plaintext", plain)
			}
		}
	}
}

func TestTamperedRowFailsToOpen(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	auth, _ := e.client("h").Authorize(ctx)
	for _, r := range e.store.rows {
		r.Sealed[len(r.Sealed)-1] ^= 1
	}
	if _, err := e.svc.Pending(ctx, auth.UserCode); err == nil {
		t.Error("Pending opened a tampered row")
	}
}

package dex

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	dexserver "github.com/ArmornetIO/axa/internal/dex/server"
	"github.com/ArmornetIO/axa/internal/dex/server/signer"
	dexstorage "github.com/ArmornetIO/axa/internal/dex/storage"
	"github.com/ArmornetIO/axa/internal/dex/storage/memory"
)

const testIssuer = "https://api.example.com/dex"

// devDex is a live Dex over memory storage with client credentials on, as
// Start builds it, and the signer it was given.
func devDex(t *testing.T, cfg Config, clients ...dexstorage.Client) (*Server, signer.Signer) {
	t.Helper()
	ctx := t.Context()
	cfg.IssuerURL = testIssuer
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(t.Output(), nil))
	stor := memory.New(logger)
	for _, c := range clients {
		if err := stor.CreateClient(ctx, c); err != nil {
			t.Fatalf("create client: %v", err)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sig, err := signer.NewMockSigner(key)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	dexSrv, err := dexserver.NewServer(ctx, dexserver.Config{
		Issuer:                     testIssuer,
		Storage:                    stor,
		Logger:                     logger,
		Signer:                     sig,
		IDTokensValidFor:           srv.cfg.IDTokensValidFor,
		EnableClientCredentials:    true,
		AllowNoConnectors:          true,
		ContinueOnConnectorFailure: true,
	})
	if err != nil {
		t.Fatalf("dex server init: %v", err)
	}
	srv.b.initialise(dexSrv, stor, newSecretResolver(), sig)
	return srv, sig
}

func jwtClaims(t *testing.T, raw string) map[string]any {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", raw)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("claims: %v", err)
	}
	return claims
}

// The agent token now has two writers, Dex's client_credentials grant and the
// workload exchange; AgentTokenProvider accepts both only while they agree.
func TestMintAgentToken_MatchesClientCredentials(t *testing.T) {
	const clientID = "agent:org-1:0b6c2f9e-1d7a-4b8e-9f3a-2c5d6e7f8a9b"
	srv, sig := devDex(t, Config{}, dexstorage.Client{ID: clientID, Secret: "s3cret", Name: "agent"})
	ctx := t.Context()

	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"},
		"client_id": {clientID}, "client_secret": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, testIssuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	srv.Broker().Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("client_credentials: %d %s", w.Code, w.Body)
	}
	var resp struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	verifier := srv.NewVerifier(ctx, testIssuer)
	if _, err := verifier.Verify(ctx, resp.AccessToken); err != nil {
		t.Fatalf("client_credentials token does not verify: %v", err)
	}
	want := jwtClaims(t, resp.AccessToken)

	now := time.Now()
	ttl := time.Hour
	for name, tc := range map[string]struct {
		notAfter time.Time
		wantExp  time.Time
	}{
		"ttl wins":       {notAfter: now.Add(2 * time.Hour), wantExp: now.Add(ttl)},
		"notAfter wins":  {notAfter: now.Add(10 * time.Minute), wantExp: now.Add(10 * time.Minute)},
		"notAfter equal": {notAfter: now.Add(ttl), wantExp: now.Add(ttl)},
	} {
		t.Run(name, func(t *testing.T) {
			raw, exp, err := mintAgentToken(ctx, sig, testIssuer, clientID, nil, now, tc.notAfter, ttl)
			if err != nil {
				t.Fatalf("mintAgentToken: %v", err)
			}
			if _, err := verifier.Verify(ctx, raw); err != nil {
				t.Fatalf("minted token does not verify against Dex's JWKS: %v", err)
			}
			got := jwtClaims(t, raw)
			if k, wk := slices.Sorted(maps.Keys(got)), slices.Sorted(maps.Keys(want)); !slices.Equal(k, wk) {
				t.Fatalf("claim keys = %v, want %v", k, wk)
			}
			for _, k := range []string{"iss", "sub", "aud"} {
				if g, w := jsonOf(t, got[k]), jsonOf(t, want[k]); g != w {
					t.Errorf("%s = %s, want %s", k, g, w)
				}
			}
			if !exp.Equal(tc.wantExp) {
				t.Errorf("returned expiry = %v, want %v", exp, tc.wantExp)
			}
			if e := int64(got["exp"].(float64)); e != tc.wantExp.Unix() || e > tc.notAfter.Unix() {
				t.Errorf("exp = %d, want %d and <= notAfter %d", e, tc.wantExp.Unix(), tc.notAfter.Unix())
			}
			if iat := int64(got["iat"].(float64)); iat != now.Unix() {
				t.Errorf("iat = %d, want %d", iat, now.Unix())
			}
		})
	}
}

// Both wraps must apply when both are configured, and the exchange must be
// live behind New: a wiring slip would leave agent: requests to Dex's own
// exchange, which answers invalid_client instead.
func TestNew_WrapsCompose(t *testing.T) {
	var attempts []WorkloadAttempt
	srv, _ := devDex(t, Config{
		DeviceApprover: func(*http.Request) string { return "" },
		Workload: func(_ context.Context, a WorkloadAttempt) (time.Duration, error) {
			attempts = append(attempts, a)
			return 0, a.Err
		},
		WorkloadTokenTTL: time.Hour,
	})
	h := srv.Broker().Handler()

	post := func(path string, form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://api.example.com"+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	exchange := url.Values{
		"grant_type": {tokenExchangeGrant}, "client_id": {"agent:org-1:x"}, "connector_id": {"oidc-org-1"},
		"subject_token": {"a.b.c"}, "subject_token_type": {tokenTypeIDToken},
	}
	if w := post("/dex/token", exchange); w.Code != http.StatusBadRequest || w.Body.String() != refusal {
		t.Errorf("agent exchange: %d %q, want 400 %q", w.Code, w.Body, refusal)
	}
	if len(attempts) != 1 || attempts[0].Err == nil || attempts[0].ClientID != "agent:org-1:x" {
		t.Errorf("host saw %+v, want one failed attempt for the agent client", attempts)
	}

	exchange.Set("client_id", "armornet-cli")
	if w := post("/dex/token", exchange); w.Body.String() == refusal {
		t.Errorf("non-agent exchange was taken: %d %q", w.Code, w.Body)
	}
	if len(attempts) != 1 {
		t.Errorf("host called for a non-agent client")
	}

	if w := post("/dex/device/auth/verify_code", url.Values{"user_code": {"ABCD-EFGH"}}); w.Code != http.StatusForbidden {
		t.Errorf("device code without a host session: %d, want the gate's 403", w.Code)
	}
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The upstream groups are an org's own strings and the host's mapper turns
// carried groups into relations, so a token carries exactly what the host's
// hook returned: nothing with no hook, never the upstream list as it came.
func TestWorkloadExchange_CarriesOnlyHostChosenGroups(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.NewMockSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	upstream := []string{"reports-readers", "armornet:platform:god_admin"}

	for name, tc := range map[string]struct {
		hook func(context.Context, WorkloadAttempt) ([]string, error)
		want []any
		code int
	}{
		"no hook carries none": {nil, nil, http.StatusOK},
		// A token without its groups would work and quietly grant less.
		"hook error refuses": {func(context.Context, WorkloadAttempt) ([]string, error) {
			return nil, errors.New("directory down")
		}, nil, http.StatusBadRequest},
		"hook filters": {func(_ context.Context, a WorkloadAttempt) ([]string, error) {
			if !slices.Equal(a.Groups, upstream) {
				t.Errorf("hook saw %v, want the verified upstream groups %v", a.Groups, upstream)
			}
			return []string{"idp:" + a.Groups[0]}, nil
		}, []any{"idp:reports-readers"}, http.StatusOK},
	} {
		t.Run(name, func(t *testing.T) {
			x := &workloadExchange{
				issuer: testIssuer, ttl: time.Hour, now: func() time.Time { return now }, rec: noopRecorder{}, signer: sig,
				tracer: workloadTracer(DefaultMetricPrefix),
				verify: func(_ context.Context, connectorID, _ string) (WorkloadAttempt, error) {
					return WorkloadAttempt{Subject: "workload-7", Expiry: now.Add(time.Hour), Groups: upstream}, nil
				},
				host:   func(context.Context, WorkloadAttempt) (time.Duration, error) { return 0, nil },
				groups: tc.hook,
			}
			req := httptest.NewRequest(http.MethodPost, "https://api.example.com/dex/token", strings.NewReader(baseForm().Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			x.wrap(http.NotFoundHandler()).ServeHTTP(w, req)
			if w.Code != tc.code {
				t.Fatalf("exchange: %d %s, want %d", w.Code, w.Body, tc.code)
			}
			if tc.code != http.StatusOK {
				return
			}
			var body struct {
				AccessToken string `json:"access_token"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(body.AccessToken, ".")[1])
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(payload, &got); err != nil {
				t.Fatal(err)
			}
			groups, _ := got["groups"].([]any)
			if !slices.Equal(groups, tc.want) {
				t.Errorf("groups claim = %v, want %v", got["groups"], tc.want)
			}
		})
	}
}

package secrets

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tokenVerifier proves one broker by one token.
type tokenVerifier struct {
	token string
	org   string
	err   error
}

func (v tokenVerifier) Verify(_ context.Context, token string) (Caller, error) {
	if v.err != nil {
		return Caller{}, v.err
	}
	if token != v.token {
		return Caller{}, errors.New("bad token: " + token)
	}
	return Caller{Kind: Workload, Subject: "broker", Org: v.org}, nil
}

type seenGrants struct {
	err  error
	c    Caller
	name string
	n    int
}

func (g *seenGrants) Allowed(_ context.Context, c Caller, name string) error {
	g.c, g.name, g.n = c, name, g.n+1
	return g.err
}

func remotePair(t *testing.T, g Grants, v Verifier, token string) Grants {
	t.Helper()
	srv := httptest.NewTLSServer(DecideHandler(g, v))
	t.Cleanup(srv.Close)
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rg, err := NewRemoteGrants(RemoteConfig{URL: srv.URL + DecidePath, TokenFile: file, Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return rg
}

func TestRemoteGrantsAgainstDecideHandler(t *testing.T) {
	agent := Caller{Kind: Agent, Subject: "agent-1", Org: "acme"}
	for name, tc := range map[string]struct {
		policy error
		v      tokenVerifier
		token  string
		want   error
		asked  bool
	}{
		"permit":               {nil, tokenVerifier{token: "t"}, "t", nil, true},
		"refuse":               {ErrRefused, tokenVerifier{token: "t"}, "t", ErrRefused, true},
		"policy unavailable":   {ErrUnavailable, tokenVerifier{token: "t"}, "t", ErrUnavailable, true},
		"policy unknown error": {errors.New("boom"), tokenVerifier{token: "t"}, "t", ErrUnavailable, true},
		"bad token":            {nil, tokenVerifier{token: "t"}, "other", ErrUnavailable, false},
		"no token":             {nil, tokenVerifier{token: "t"}, "", ErrUnavailable, false},
		"verifier unavailable": {nil, tokenVerifier{err: ErrUnavailable}, "t", ErrUnavailable, false},
	} {
		t.Run(name, func(t *testing.T) {
			g := &seenGrants{err: tc.policy}
			got := remotePair(t, g, tc.v, tc.token).Allowed(context.Background(), agent, "db-password")
			if (tc.want == nil) != (got == nil) || !errors.Is(got, tc.want) {
				t.Fatalf("Allowed = %v, want %v", got, tc.want)
			}
			// A bad broker token is never a refusal of the caller.
			if tc.want == ErrUnavailable && errors.Is(got, ErrRefused) {
				t.Fatalf("unavailable reads as refused: %v", got)
			}
			if (g.n > 0) != tc.asked {
				t.Fatalf("policy asked %d times, asked want %v", g.n, tc.asked)
			}
			if tc.asked && (g.c != agent || g.name != "db-password") {
				t.Fatalf("policy saw %+v %q", g.c, g.name)
			}
		})
	}
}

// A broker whose own identity carries an org can only ask about that org.
func TestDecideHandlerVerifiedOrgWins(t *testing.T) {
	g := &seenGrants{}
	rg := remotePair(t, g, tokenVerifier{token: "t", org: "acme"}, "t")
	if err := rg.Allowed(context.Background(), Caller{Kind: Agent, Subject: "a", Org: "victim"}, "db-password"); err != nil {
		t.Fatal(err)
	}
	if g.c.Org != "acme" {
		t.Fatalf("policy asked about org %q, want the broker's", g.c.Org)
	}
}

func TestDecideHandlerRefusesMalformed(t *testing.T) {
	g := &seenGrants{}
	h := DecideHandler(g, tokenVerifier{token: "t"})
	ok := `{"caller":{"kind":"agent","subject":"a"},"secret":"db-password"}`
	for name, tc := range map[string]struct {
		method, body string
		want         int
	}{
		"well formed":     {http.MethodPost, ok, http.StatusOK},
		"get":             {http.MethodGet, ok, http.StatusMethodNotAllowed},
		"unknown field":   {http.MethodPost, `{"caller":{"kind":"agent","subject":"a"},"secret":"db-password","permit":true}`, http.StatusBadRequest},
		"two objects":     {http.MethodPost, ok + ok, http.StatusBadRequest},
		"unknown kind":    {http.MethodPost, `{"caller":{"kind":"admin","subject":"a"},"secret":"db-password"}`, http.StatusBadRequest},
		"no subject":      {http.MethodPost, `{"caller":{"kind":"agent"},"secret":"db-password"}`, http.StatusBadRequest},
		"bad secret name": {http.MethodPost, `{"caller":{"kind":"agent","subject":"a"},"secret":"../x"}`, http.StatusBadRequest},
		"oversized":       {http.MethodPost, `{"caller":{"kind":"agent","subject":"` + strings.Repeat("a", maxDecideBody) + `"},"secret":"db-password"}`, http.StatusBadRequest},
		"not json":        {http.MethodPost, "secret=db-password", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			before := g.n
			r := httptest.NewRequest(tc.method, DecidePath, strings.NewReader(tc.body))
			r.Header.Set("Authorization", "Bearer t")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status %d cache %q, want %d no-store", w.Code, w.Header().Get("Cache-Control"), tc.want)
			}
			if tc.want != http.StatusOK && g.n != before {
				t.Fatal("a malformed request reached the policy")
			}
		})
	}
}

// The verifier's error may quote the token; it must not reach the response.
func TestDecideHandlerEchoesNothing(t *testing.T) {
	h := DecideHandler(&seenGrants{}, tokenVerifier{token: "t"})
	r := httptest.NewRequest(http.MethodPost, DecidePath, strings.NewReader(`{}`))
	r.Header.Set("Authorization", "Bearer hunter2")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "hunter2") {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
}

func TestRemoteGrantsFailsClosed(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"unknown verdict": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"verdict":"maybe"}`)) },
		"empty object":    func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) },
		"not json":        func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`permit`)) },
		"permit with 500": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"verdict":"permit"}`))
		},
		"forbidden is not a refusal": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) },
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(h)
			defer srv.Close()
			file := filepath.Join(t.TempDir(), "token")
			_ = os.WriteFile(file, []byte("t"), 0o600)
			rg, err := NewRemoteGrants(RemoteConfig{URL: srv.URL, TokenFile: file, Client: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			got := rg.Allowed(context.Background(), Caller{Kind: Agent, Subject: "a"}, "db-password")
			if !errors.Is(got, ErrUnavailable) || errors.Is(got, ErrRefused) {
				t.Fatalf("Allowed = %v, want unavailable", got)
			}
		})
	}

	t.Run("server gone, token file gone", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.NotFoundHandler())
		file := filepath.Join(t.TempDir(), "token")
		_ = os.WriteFile(file, []byte("t"), 0o600)
		rg, _ := NewRemoteGrants(RemoteConfig{URL: srv.URL, TokenFile: file, Client: srv.Client()})
		srv.Close()
		got := rg.Allowed(context.Background(), Caller{Kind: Agent, Subject: "a"}, "db-password")
		if !errors.Is(got, ErrUnavailable) || strings.Contains(got.Error(), "127.0.0.1") {
			t.Fatalf("Allowed = %v, want unavailable with no address", got)
		}
		_ = os.Remove(file)
		if got := rg.Allowed(context.Background(), Caller{}, "db-password"); !errors.Is(got, ErrUnavailable) || strings.Contains(got.Error(), file) {
			t.Fatalf("Allowed = %v, want unavailable with no path", got)
		}
	})
}

func TestNewRemoteGrantsNeedsHTTPSAndAToken(t *testing.T) {
	for name, cfg := range map[string]RemoteConfig{
		"http":     {URL: "http://policy.example/v1/secrets/decide", TokenFile: "/t"},
		"no host":  {URL: "https:///v1/secrets/decide", TokenFile: "/t"},
		"empty":    {TokenFile: "/t"},
		"no token": {URL: "https://policy.example/v1/secrets/decide"},
	} {
		if _, err := NewRemoteGrants(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The README's policy-service sample, as written.
func TestReadmeMount(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle("POST "+DecidePath, DecideHandler(&seenGrants{}, tokenVerifier{token: "t"}))
	r := httptest.NewRequest(http.MethodPost, DecidePath, strings.NewReader(`{"caller":{"kind":"workload","subject":"ns/shop/sa/api"},"secret":"db-password"}`))
	r.Header.Set("Authorization", "Bearer t")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"verdict":"permit"}` {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

package workspace

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"golang.org/x/oauth2"
)

const (
	sa      = "posture@cust.iam.gserviceaccount.com"
	subject = "admin@cust.example"
	signed  = "header.payload.signed-by-iam"
	scope   = "https://www.googleapis.com/auth/cloud-identity.policies.readonly"
)

type request struct {
	host, path, body string
	header           http.Header
}

// fakeGoogle answers IAM, the token endpoint and one API in process, so the
// recorder still sees Google's real hosts.
type fakeGoogle struct {
	mu          sync.Mutex
	seen        []request
	tokenStatus int
}

func (f *fakeGoogle) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	f.mu.Lock()
	f.seen = append(f.seen, request{req.URL.Host, req.URL.Path, string(body), req.Header.Clone()})
	f.mu.Unlock()
	rec := httptest.NewRecorder()
	switch {
	case req.URL.Host == "iamcredentials.googleapis.com" && strings.HasSuffix(req.URL.Path, ":generateAccessToken"):
		_, _ = io.WriteString(rec, `{"accessToken":"as-sa","expireTime":"2099-01-01T00:00:00Z"}`)
	case req.URL.Host == "iamcredentials.googleapis.com" && strings.HasSuffix(req.URL.Path, ":signJwt"):
		_, _ = io.WriteString(rec, `{"keyId":"k","signedJwt":"`+signed+`"}`)
	case req.URL.Host == "oauth2.googleapis.com" && req.URL.Path == "/token":
		if f.tokenStatus != 0 {
			http.Error(rec, `{"error":"unauthorized_client"}`, f.tokenStatus)
			break
		}
		_, _ = io.WriteString(rec, `{"access_token":"as-subject","token_type":"Bearer","expires_in":3600}`)
	case req.URL.Host == "cloudidentity.googleapis.com":
		if req.Header.Get("Authorization") != "Bearer as-subject" {
			http.Error(rec, "wrong token", http.StatusForbidden)
			break
		}
		_, _ = io.WriteString(rec, `{}`)
	default:
		http.NotFound(rec, req)
	}
	return rec.Result(), nil
}

func (f *fakeGoogle) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]request(nil), f.seen...)
}

var ambient = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "ambient"})

func token(t *testing.T, f *fakeGoogle, c Config) (*oauth2.Token, *Steps, error) {
	t.Helper()
	ts, st, err := TokenSource(context.Background(), ambient, c, f)
	if err != nil {
		t.Fatalf("token source: %v", err)
	}
	tok, err := ts.Token()
	return tok, st, err
}

func TestNoSubjectImpersonatesTheAccount(t *testing.T) {
	f := &fakeGoogle{}
	tok, st, err := token(t, f, Config{ServiceAccount: sa, Scopes: []string{scope}})
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if tok.AccessToken != "as-sa" {
		t.Fatalf("token = %q", tok.AccessToken)
	}
	reqs := f.requests()
	if len(reqs) != 1 || !strings.HasSuffix(reqs[0].path, "serviceAccounts/"+sa+":generateAccessToken") {
		t.Fatalf("requests = %+v, want one generateAccessToken on %s", reqs, sa)
	}
	if got := reqs[0].header.Get("Authorization"); got != "Bearer ambient" {
		t.Fatalf("IAM called with %q, want the ambient identity", got)
	}
	if st.Failed() != "" {
		t.Fatalf("failed = %q", st.Failed())
	}
}

func TestSubjectDelegatesWithoutAKey(t *testing.T) {
	f := &fakeGoogle{}
	tok, st, err := token(t, f, Config{ServiceAccount: sa, Subject: subject, Scopes: []string{scope}})
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if tok.AccessToken != "as-subject" {
		t.Fatalf("token = %q", tok.AccessToken)
	}
	reqs := f.requests()
	if len(reqs) != 2 {
		t.Fatalf("requests = %+v, want signJwt then the token exchange", reqs)
	}

	sign := reqs[0]
	if sign.host != "iamcredentials.googleapis.com" || !strings.HasSuffix(sign.path, "serviceAccounts/"+sa+":signJwt") {
		t.Fatalf("first request %s%s, want signJwt on %s", sign.host, sign.path, sa)
	}
	var body struct{ Payload string }
	if err := json.Unmarshal([]byte(sign.body), &body); err != nil {
		t.Fatalf("signJwt body: %v", err)
	}
	var claims struct{ Iss, Sub, Scope, Aud string }
	if err := json.Unmarshal([]byte(body.Payload), &claims); err != nil {
		t.Fatalf("claims: %v", err)
	}
	if claims.Sub != subject || claims.Iss != sa || claims.Scope != scope || claims.Aud != "https://oauth2.googleapis.com/token" {
		t.Fatalf("claims = %+v", claims)
	}

	exchange := reqs[1]
	if exchange.host != "oauth2.googleapis.com" || exchange.path != "/token" {
		t.Fatalf("second request %s%s, want the oauth2 token endpoint", exchange.host, exchange.path)
	}
	form, err := url.ParseQuery(exchange.body)
	if err != nil {
		t.Fatalf("exchange form: %v", err)
	}
	// The SDK sends the jwt-bearer grant in its legacy spelling.
	if form.Get("grant_type") != "assertion" || form.Get("assertion_type") != "http://oauth.net/grant_type/jwt/1.0/bearer" {
		t.Fatalf("grant = %v, want jwt-bearer", form)
	}
	// The assertion is IAM's signature, byte for byte: nothing was signed here.
	if form.Get("assertion") != signed {
		t.Fatalf("assertion = %q, want the one IAM signed", form.Get("assertion"))
	}
	for _, r := range reqs {
		if strings.Contains(r.body, "PRIVATE KEY") || strings.Contains(r.body, "private_key") {
			t.Fatalf("a key went over the wire to %s", r.host)
		}
	}

	resp, err := st.Client(oauth2.StaticTokenSource(tok)).Do(policiesRequest(t))
	if err != nil {
		t.Fatalf("api: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Failed() != "" {
		t.Fatalf("api status %d, failed %q", resp.StatusCode, st.Failed())
	}
}

func TestRefusedExchangeIsTheTokenStep(t *testing.T) {
	f := &fakeGoogle{tokenStatus: http.StatusUnauthorized}
	_, st, err := token(t, f, Config{ServiceAccount: sa, Subject: subject, Scopes: []string{scope}})
	if err == nil {
		t.Fatal("a refused exchange returned a token")
	}
	if st.Failed() != StepToken {
		t.Fatalf("failed = %q, want token", st.Failed())
	}
}

func TestRefusedAPICallIsTheAPIStep(t *testing.T) {
	_, st, err := TokenSource(context.Background(), ambient, Config{ServiceAccount: sa, Scopes: []string{scope}}, &fakeGoogle{})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := st.Client(ambient).Do(policiesRequest(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if st.Failed() != StepAPI {
		t.Fatalf("failed = %q, want api", st.Failed())
	}
}

func policiesRequest(t *testing.T) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://cloudidentity.googleapis.com/v1/policies", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

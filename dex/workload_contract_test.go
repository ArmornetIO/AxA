package dex

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ArmornetIO/axa/internal/dex/server/signer"
)

// The token exchange (RFC 8693) as the wrap serves it, case by case. The verifier
// and the host are faked: each has its own tests, and this one pins what the
// wrap does with their answers.

const (
	grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	typeIDToken        = "urn:ietf:params:oauth:token-type:id_token"
	typeJWT            = "urn:ietf:params:oauth:token-type:jwt"
	typeAccessToken    = "urn:ietf:params:oauth:token-type:access_token"
	contractClient     = "agent:org-1:0b6c2f9e-1d7a-4b8e-9f3a-2c5d6e7f8a9b"
	contractConnector  = "oidc-org-1"
	contractToken      = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3b3JrbG9hZCJ9.c2ln"
	refusalBody        = `{"error":"invalid_request"}`
	nextStatus         = 299
)

type issued struct {
	lifetime time.Duration
	by       boundBy
}

type fakeRecorder struct {
	noopRecorder
	verified []verifyResult
	issued   []issued
}

func (f *fakeRecorder) verifyDone(_ context.Context, r verifyResult, _ time.Duration) {
	f.verified = append(f.verified, r)
}

func (f *fakeRecorder) tokenIssued(_ context.Context, d time.Duration, by boundBy) {
	f.issued = append(f.issued, issued{d, by})
}

type verifyCall struct{ connectorID, raw string }

type contractRow struct {
	name string
	// edit changes the base request's form; body, when set, replaces it.
	edit        func(url.Values)
	body        string
	method      string
	path        string
	contentType string
	query       string

	upstream time.Duration // the subject token's remaining life
	// verifyErr fails the fake verifier; leak makes it return claims anyway.
	verifyErr error
	leak      bool
	orgCap    time.Duration
	hostErr   error

	want          string // "ok", "refuse" or "next"
	wantVerify    int
	wantHost      int
	wantHostErr   bool
	wantExpiresIn int64
	wantBound     boundBy
}

func baseForm() url.Values {
	return url.Values{
		"grant_type":         {grantTokenExchange},
		"client_id":          {contractClient},
		"connector_id":       {contractConnector},
		"subject_token":      {contractToken},
		"subject_token_type": {typeIDToken},
	}
}

func set(k, v string) func(url.Values) { return func(f url.Values) { f.Set(k, v) } }
func del(k string) func(url.Values)    { return func(f url.Values) { f.Del(k) } }
func clear(f url.Values)               { maps.DeleteFunc(f, func(string, []string) bool { return true }) }

func contractRows() []contractRow {
	ok := func(name string, edit func(url.Values), upstream, orgCap time.Duration, expiresIn int64, by boundBy) contractRow {
		return contractRow{name: name, edit: edit, upstream: upstream, orgCap: orgCap,
			want: "ok", wantVerify: 1, wantHost: 1, wantExpiresIn: expiresIn, wantBound: by}
	}
	// Refused before the verifier: the host still records the attempt.
	early := func(name string, edit func(url.Values)) contractRow {
		return contractRow{name: name, edit: edit, upstream: 2 * time.Hour,
			want: "refuse", wantHost: 1, wantHostErr: true}
	}
	// Every verifier failure in the contract table looks the same to the wrap.
	unverified := func(name string) contractRow {
		return contractRow{name: name, upstream: 2 * time.Hour, verifyErr: errors.New(name),
			want: "refuse", wantVerify: 1, wantHost: 1, wantHostErr: true}
	}
	hostSaysNo := func(name string) contractRow {
		return contractRow{name: name, upstream: 2 * time.Hour, hostErr: errors.New(name),
			want: "refuse", wantVerify: 1, wantHost: 1}
	}
	next := func(name string, r contractRow) contractRow {
		r.name, r.want = name, "next"
		return r
	}

	return []contractRow{
		// 200: expires_in is the least of upstream, server TTL (1h) and org cap.
		ok("bound, server ttl wins", nil, 2*time.Hour, 0, 3600, boundByServer),
		ok("bound, org cap wins", nil, 2*time.Hour, 30*time.Minute, 1800, boundByOrg),
		ok("bound, upstream wins", nil, 10*time.Minute, 30*time.Minute, 600, boundByUpstream),
		ok("org cap above server ttl is lowered", nil, 2*time.Hour, 2*time.Hour, 3600, boundByServer),
		ok("jwt subject token type", set("subject_token_type", typeJWT), 2*time.Hour, 0, 3600, boundByServer),
		ok("requested access_token", set("requested_token_type", typeAccessToken), 2*time.Hour, 0, 3600, boundByServer),
		ok("scope ignored", set("scope", "openid groups offline_access"), 2*time.Hour, 0, 3600, boundByServer),
		ok("forged org_id, groups and client_id claims", set("subject_token",
			"eyJhbGciOiJSUzI1NiJ9.eyJvcmdfaWQiOiJvcmctMiIsImdyb3VwcyI6WyJhZG1pbiJdLCJjbGllbnRfaWQiOiJhZ2VudDpvcmctMjp4In0.c2ln"),
			2*time.Hour, 0, 3600, boundByServer),

		// 400 before the form is understood: nothing to record.
		{name: "form unparsable", body: "grant_type=" + url.QueryEscape(grantTokenExchange) +
			"&client_id=" + url.QueryEscape(contractClient) + "&subject_token=%zz", want: "refuse"},
		{name: "form over the size bound", edit: set("subject_token", strings.Repeat("a", 70<<10)), want: "refuse"},

		// 400 for anything in the URL: a token there is written to access logs.
		{name: "subject_token in the query", edit: del("subject_token"),
			query: "subject_token=" + url.QueryEscape(contractToken), want: "refuse"},
		{name: "whole request in the query, empty form", edit: clear, query: baseForm().Encode(), want: "refuse"},
		{name: "whole request in the query, no form", edit: clear, contentType: "text/plain",
			query: baseForm().Encode(), want: "refuse"},
		{name: "grant only in the query", edit: del("grant_type"),
			query: "grant_type=" + url.QueryEscape(grantTokenExchange), want: "refuse"},
		{name: "any query at all", query: "x=1", want: "refuse"},

		// 400 on the request's own shape.
		early("connector_id missing", del("connector_id")),
		early("subject_token missing", del("subject_token")),
		early("subject_token_type missing", del("subject_token_type")),
		early("subject_token_type access_token", set("subject_token_type", typeAccessToken)),
		early("subject_token_type saml2", set("subject_token_type", "urn:ietf:params:oauth:token-type:saml2")),
		early("requested_token_type refresh_token", set("requested_token_type", "urn:ietf:params:oauth:token-type:refresh_token")),
		early("requested_token_type id_token", set("requested_token_type", typeIDToken)),

		// 400 from the verifier.
		unverified("token over 16 KiB"),
		unverified("unsigned"),
		unverified("wrongly typed"),
		unverified("signature"),
		unverified("issuer"),
		unverified("expiry"),
		unverified("algorithm"),
		unverified("connector missing"),
		unverified("connector not OIDC"),
		unverified("issuer unreachable"),
		{name: "verifier returns claims with its error", upstream: 2 * time.Hour, verifyErr: errors.New("signature"),
			leak: true, want: "refuse", wantVerify: 1, wantHost: 1, wantHostErr: true},
		{name: "verified but already expired", upstream: -time.Second,
			want: "refuse", wantVerify: 1, wantHost: 1, wantHostErr: true},

		// 400 from the host.
		hostSaysNo("no binding"),
		hostSaysNo("client mismatch"),
		hostSaysNo("audience mismatch"),

		// Everything else is upstream Dex's, unchanged.
		next("non-agent client", contractRow{edit: set("client_id", "armornet-cli")}),
		next("agent-like prefix", contractRow{edit: set("client_id", "agentx:org-1:x")}),
		next("upper-case prefix", contractRow{edit: set("client_id", "Agent:org-1:x")}),
		next("client_credentials grant", contractRow{edit: set("grant_type", "client_credentials")}),
		next("authorization_code grant", contractRow{edit: set("grant_type", "authorization_code")}),
		next("GET", contractRow{method: http.MethodGet}),
		next("other path", contractRow{path: "/dex/device/code"}),
		next("JSON body", contractRow{contentType: "application/json"}),
		next("non-agent client with a query", contractRow{edit: set("client_id", "armornet-cli"), query: "x=1"}),
	}
}

func TestWorkloadExchange_Contract(t *testing.T) {
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	const ttl = time.Hour
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.NewMockSigner(key)
	if err != nil {
		t.Fatal(err)
	}

	var refusals [][]byte
	for _, tc := range contractRows() {
		t.Run(tc.name, func(t *testing.T) {
			var verifies []verifyCall
			var hosts []WorkloadAttempt
			rec := &fakeRecorder{}
			x := &workloadExchange{
				tracer: workloadTracer(DefaultMetricPrefix),
				issuer: testIssuer,
				ttl:    ttl,
				now:    func() time.Time { return now },
				rec:    rec,
				signer: sig,
				verify: func(_ context.Context, connectorID, raw string) (WorkloadAttempt, error) {
					verifies = append(verifies, verifyCall{connectorID, raw})
					a := WorkloadAttempt{ConnectorID: connectorID}
					if tc.verifyErr == nil || tc.leak {
						a.Subject, a.Audience, a.Expiry = "workload-7", []string{"armornet"}, now.Add(tc.upstream)
					}
					a.Err = tc.verifyErr
					return a, tc.verifyErr
				},
				host: func(_ context.Context, a WorkloadAttempt) (time.Duration, error) {
					hosts = append(hosts, a)
					return tc.orgCap, tc.hostErr
				},
			}
			var nextBody string
			h := x.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				nextBody = string(b)
				w.WriteHeader(nextStatus)
			}))

			form := baseForm()
			if tc.edit != nil {
				tc.edit(form)
			}
			body := form.Encode()
			if tc.body != "" {
				body = tc.body
			}
			method, path, ct := http.MethodPost, "/dex/token", "application/x-www-form-urlencoded"
			if tc.method != "" {
				method = tc.method
			}
			if tc.path != "" {
				path = tc.path
			}
			if tc.contentType != "" {
				ct = tc.contentType
			}
			target := "https://api.example.com" + path
			if tc.query != "" {
				target += "?" + tc.query
			}
			req := httptest.NewRequest(method, target, strings.NewReader(body))
			req.Header.Set("Content-Type", ct)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)

			if len(verifies) != tc.wantVerify {
				t.Errorf("verifier called %d times, want %d", len(verifies), tc.wantVerify)
			}
			for _, v := range verifies {
				if v != (verifyCall{form.Get("connector_id"), form.Get("subject_token")}) {
					t.Errorf("verifier got %+v", v)
				}
			}
			if len(hosts) != tc.wantHost {
				t.Fatalf("host called %d times, want %d", len(hosts), tc.wantHost)
			}
			for _, a := range hosts {
				if a.ClientID != contractClient || a.ConnectorID != form.Get("connector_id") {
					t.Errorf("host saw client %q connector %q", a.ClientID, a.ConnectorID)
				}
				if (a.Err != nil) != tc.wantHostErr {
					t.Errorf("host saw Err = %v, want set: %v", a.Err, tc.wantHostErr)
				}
				if a.Err != nil && (a.Subject != "" || a.Audience != nil || !a.Expiry.IsZero()) {
					t.Errorf("host saw claims beside Err: %+v", a)
				}
			}

			switch tc.want {
			case "next":
				if w.Code != nextStatus {
					t.Fatalf("status %d, want the request passed on", w.Code)
				}
				if nextBody != body {
					t.Errorf("next got a different body")
				}
			case "refuse":
				if w.Code != http.StatusBadRequest {
					t.Errorf("status %d, want 400", w.Code)
				}
				if got := w.Body.String(); got != refusalBody {
					t.Errorf("body %q, want %q", got, refusalBody)
				}
				if len(rec.issued) != 0 {
					t.Errorf("recorded an issued token on a refusal")
				}
				refusals = append(refusals, bytes.Clone(w.Body.Bytes()))
			case "ok":
				assertIssued(t, w, rec, tc, now, ttl)
			}
		})
	}
	for _, r := range refusals {
		if !bytes.Equal(r, refusals[0]) {
			t.Fatalf("refusal bodies differ: %q vs %q", r, refusals[0])
		}
	}
}

func assertIssued(t *testing.T, w *httptest.ResponseRecorder, rec *fakeRecorder, tc contractRow, now time.Time, ttl time.Duration) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d %s, want 200", w.Code, w.Body)
	}
	for k, v := range map[string]string{"Cache-Control": "no-store", "Pragma": "no-cache", "Content-Type": "application/json"} {
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if keys := slices.Sorted(maps.Keys(resp)); !slices.Equal(keys, []string{"access_token", "expires_in", "issued_token_type", "token_type"}) {
		t.Errorf("response fields = %v", keys)
	}
	if resp["issued_token_type"] != typeAccessToken || resp["token_type"] != "Bearer" {
		t.Errorf("issued_token_type %v, token_type %v", resp["issued_token_type"], resp["token_type"])
	}
	expiresIn := int64(resp["expires_in"].(float64))
	limit := min(tc.upstream, ttl)
	if tc.orgCap > 0 {
		limit = min(limit, tc.orgCap)
	}
	if expiresIn != tc.wantExpiresIn || expiresIn > int64(limit/time.Second) {
		t.Errorf("expires_in = %d, want %d and <= %d", expiresIn, tc.wantExpiresIn, int64(limit/time.Second))
	}

	claims := jwtClaims(t, resp["access_token"].(string))
	if keys := slices.Sorted(maps.Keys(claims)); !slices.Equal(keys, []string{"aud", "exp", "iat", "iss", "sub"}) {
		t.Errorf("token claims = %v", keys)
	}
	if claims["sub"] != contractClient || claims["aud"] != contractClient || claims["iss"] != testIssuer {
		t.Errorf("token sub %v aud %v iss %v", claims["sub"], claims["aud"], claims["iss"])
	}
	if exp := int64(claims["exp"].(float64)); exp > now.Add(tc.upstream).Unix() || exp != now.Unix()+expiresIn {
		t.Errorf("token exp %d, upstream %d, expires_in %d", exp, now.Add(tc.upstream).Unix(), expiresIn)
	}

	if want := []issued{{time.Duration(tc.wantExpiresIn) * time.Second, tc.wantBound}}; !slices.Equal(rec.issued, want) {
		t.Errorf("recorded %v, want %v", rec.issued, want)
	}
	// verify_duration is the verifier's to record (TestWorkloadVerify), not the wrap's.
}

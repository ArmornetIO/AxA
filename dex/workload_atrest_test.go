package dex

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/ArmornetIO/axa/internal/dex/server/signer"
)

// Neither the org IdP's token nor the agent token minted from it is ever
// written at rest: logs and spans are shipped to storage, and a
// cached response is a copy on disk. The fakes below quote the subject token
// in every error they return, so a future change that logs or traces an error
// carries the token out and fails here.

const atRestSubject = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3b3JrbG9hZCJ9.QVQtUkVTVC1TVUJKRUNULVNJRw"

// captureTelemetry routes the default logger and the global tracer into
// memory for the test.
func captureTelemetry(t *testing.T) (*bytes.Buffer, *tracetest.SpanRecorder) {
	t.Helper()
	var logs bytes.Buffer
	prevLog, prevTP := slog.Default(), otel.GetTracerProvider()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	spans := tracetest.NewSpanRecorder()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	t.Cleanup(func() {
		slog.SetDefault(prevLog)
		otel.SetTracerProvider(prevTP)
	})
	return &logs, spans
}

// spanText is everything a span would export.
func spanText(spans *tracetest.SpanRecorder) string {
	var b strings.Builder
	for _, s := range spans.Ended() {
		fmt.Fprintf(&b, "%s %v %v\n", s.Name(), s.Status(), s.Attributes())
		for _, e := range s.Events() {
			fmt.Fprintf(&b, "%s %v\n", e.Name, e.Attributes)
		}
	}
	return b.String()
}

func TestWorkloadExchange_NoTokenAtRest(t *testing.T) {
	logs, spans := captureTelemetry(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signer.NewMockSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leak := errors.New("refused: " + atRestSubject)

	cases := []struct {
		name      string
		verifyErr error
		hostErr   error
		want      int
	}{
		{"issued", nil, nil, http.StatusOK},
		{"verifier error quoting the token", leak, nil, http.StatusBadRequest},
		{"host error quoting the token", nil, leak, http.StatusBadRequest},
	}
	var minted []string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			x := &workloadExchange{
				tracer: workloadTracer(DefaultMetricPrefix),
				issuer: testIssuer, ttl: time.Hour, now: time.Now, rec: noopRecorder{}, signer: sig,
				verify: func(_ context.Context, connectorID, _ string) (WorkloadAttempt, error) {
					a := WorkloadAttempt{ConnectorID: connectorID, Subject: "workload-7",
						Audience: []string{"armornet"}, Expiry: now.Add(2 * time.Hour), Err: tc.verifyErr}
					return a, tc.verifyErr
				},
				host: func(_ context.Context, a WorkloadAttempt) (time.Duration, error) {
					if s := fmt.Sprintf("%+v", a); a.Err == nil && strings.Contains(s, atRestSubject) {
						t.Errorf("host was handed the raw token: %s", s)
					}
					return 0, tc.hostErr
				},
			}
			form := baseForm()
			form.Set("subject_token", atRestSubject)
			req := httptest.NewRequest(http.MethodPost, "https://api.example.com/dex/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			x.wrap(http.NotFoundHandler()).ServeHTTP(w, req)

			if w.Code != tc.want {
				t.Fatalf("status %d %s, want %d", w.Code, w.Body, tc.want)
			}
			if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control %q, want no-store: a cached token response is a copy at rest", cc)
			}
			if strings.Contains(w.Body.String(), atRestSubject) {
				t.Errorf("response echoes the subject token")
			}
			if tc.want == http.StatusOK {
				var resp struct {
					AccessToken string `json:"access_token"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.AccessToken == "" {
					t.Fatalf("body %s: %v", w.Body, err)
				}
				minted = append(minted, resp.AccessToken)
			}
		})
	}

	if len(minted) == 0 {
		t.Fatal("control issued nothing; the scan below would prove nothing")
	}
	needles := map[string]string{"subject token": atRestSubject, "subject signature": atRestSubject[strings.LastIndex(atRestSubject, ".")+1:]}
	for i, tok := range minted {
		needles[fmt.Sprintf("minted token %d", i)] = tok
		needles[fmt.Sprintf("minted signature %d", i)] = tok[strings.LastIndex(tok, ".")+1:]
	}
	exported := spanText(spans)
	if !strings.Contains(exported, spanExchange) {
		t.Fatal("no exchange span recorded; the scan below would prove nothing")
	}
	for what, needle := range needles {
		if strings.Contains(logs.String(), needle) {
			t.Errorf("%s written to the log", what)
		}
		if strings.Contains(exported, needle) {
			t.Errorf("%s written to a span", what)
		}
	}
}

// The verifier's own errors travel to the host as WorkloadAttempt.Err; none of
// them may quote the token, so logging one later can't store it.
func TestWorkloadVerify_ErrorsNeverQuoteTheToken(t *testing.T) {
	logs, spans := captureTelemetry(t)
	testKeys(t)
	k1 := testKey{alg: jose.RS256, priv: rsa2048, kid: "k1"}
	conns, put := newTestConnectors(t)
	iss := newTestIssuer(t, k1.jwk())
	put("oidc-a", "oidc", map[string]any{"issuer": iss.srv.URL, "clientID": "c", "clientSecret": "s"})
	v, _ := newTestVerifier(conns, false, &fakeClock{t: time.Now()})

	const marker = "QVQtUkVTVC1NQVJLRVI" // base64url, so it survives every segment
	good := sign(t, k1, "JWT", baseClaims(iss.srv.URL, time.Now()))
	parts := strings.Split(good, ".")
	tokens := map[string]string{
		"bad signature":     parts[0] + "." + parts[1] + "." + marker,
		"bad payload":       parts[0] + "." + marker + "." + parts[2],
		"bad header":        marker + "." + parts[1] + "." + parts[2],
		"four segments":     good + "." + marker,
		"JWE shaped":        parts[0] + "." + marker + "." + marker + "." + marker + "." + marker,
		"not a JWT":         marker,
		"alg none":          b64(map[string]string{"alg": "none"}) + "." + parts[1] + "." + marker,
		"unknown connector": good + marker,
	}
	for name, raw := range tokens {
		t.Run(name, func(t *testing.T) {
			connector := "oidc-a"
			if name == "unknown connector" {
				connector = "oidc-missing"
			}
			a, err := v.Verify(context.Background(), connector, raw)
			if err == nil {
				err = a.Err
			}
			if err == nil {
				t.Fatal("verified a hostile token")
			}
			if strings.Contains(err.Error(), marker) {
				t.Errorf("error quotes the token: %v", err)
			}
		})
	}
	if strings.Contains(logs.String(), marker) || strings.Contains(spanText(spans), marker) {
		t.Errorf("verifier wrote the token to a log or span")
	}
}

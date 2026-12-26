package clients

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/ArmornetIO/axa/access"
	"github.com/ArmornetIO/axa/dex"
)

type fakeBindings struct {
	byKey  map[[2]string]WorkloadBinding
	ttl    map[string]time.Duration
	err    error // Binding
	ttlErr error // TokenTTL
}

func (f fakeBindings) Binding(_ context.Context, connectorID, subject string) (WorkloadBinding, error) {
	if f.err != nil {
		return WorkloadBinding{}, f.err
	}
	b, ok := f.byKey[[2]string{connectorID, subject}]
	if !ok {
		return WorkloadBinding{}, ErrWorkloadBindingNotFound
	}
	return b, nil
}

func (f fakeBindings) TokenTTL(_ context.Context, orgID string) (time.Duration, error) {
	return f.ttl[orgID], f.ttlErr
}

type captureSink struct {
	mu sync.Mutex
	ds []access.Decision
}

func (s *captureSink) Emit(d access.Decision) { s.mu.Lock(); s.ds = append(s.ds, d); s.mu.Unlock() }
func (s *captureSink) Dropped() uint64        { return 0 }

func exchangeCount(t *testing.T, r *sdkmetric.ManualReader, outcome, reason string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "axa.workload.exchanges" {
				continue
			}
			for _, p := range m.Data.(metricdata.Sum[int64]).DataPoints {
				o, _ := p.Attributes.Value(attribute.Key("outcome"))
				re, _ := p.Attributes.Value(attribute.Key("reason"))
				if o.AsString() == outcome && re.AsString() == reason {
					n += p.Value
				}
			}
		}
	}
	return n
}

// TestAdmit_Reasons is SC-003's host half: every refusal is one recorded,
// counted decision, and only a binding naming this exact client and an
// audience the upstream token carries admits.
func TestAdmit_Reasons(t *testing.T) {
	const (
		orgA    = "11111111-1111-1111-1111-111111111111"
		orgB    = "22222222-2222-2222-2222-222222222222"
		agentA  = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		agentB  = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
		connA   = "oidc-" + orgA
		subject = "0oa1workload"
	)
	clientA := "agent:" + orgA + ":" + agentA
	clientB := "agent:" + orgB + ":" + agentB
	bound := fakeBindings{
		byKey: map[[2]string]WorkloadBinding{
			{connA, subject}: {ID: "b1", OrgID: orgA, ClientID: clientA, ConnectorID: connA, Subject: subject, Audience: "my-api"},
		},
		ttl: map[string]time.Duration{orgA: 15 * time.Minute},
	}
	ok := dex.WorkloadAttempt{ConnectorID: connA, ClientID: clientA, Subject: subject, Audience: []string{"other", "my-api"}}

	with := func(f func(*dex.WorkloadAttempt)) dex.WorkloadAttempt { a := ok; f(&a); return a }

	tests := []struct {
		name     string
		store    fakeBindings
		attempt  dex.WorkloadAttempt
		reason   string
		outcome  access.Outcome
		resource access.Resource
		wantOrg  string // the decision's org; "" = none
		wantCap  time.Duration
	}{
		{"unverified", bound, dex.WorkloadAttempt{ConnectorID: connA, ClientID: clientA, Err: errors.New("bad signature")},
			"unverified", access.Refuse, access.Resource{Type: "connector", ID: connA}, "", 0},
		{"no binding", bound, with(func(a *dex.WorkloadAttempt) { a.Subject = "someone-else" }),
			"no_binding", access.Refuse, access.Resource{Type: "connector", ID: connA}, "", 0},
		{"client mismatch across orgs", bound, with(func(a *dex.WorkloadAttempt) { a.ClientID = clientB }),
			"client_mismatch", access.Refuse, access.Resource{Type: "agent_client", ID: agentA}, orgA, 0},
		{"audience missing", bound, with(func(a *dex.WorkloadAttempt) { a.Audience = []string{"other"} }),
			"audience", access.Refuse, access.Resource{Type: "agent_client", ID: agentA}, orgA, 0},
		{"audience near miss", bound, with(func(a *dex.WorkloadAttempt) { a.Audience = []string{"my-api-x", "my-api "} }),
			"audience", access.Refuse, access.Resource{Type: "agent_client", ID: agentA}, orgA, 0},
		{"store down fails closed", fakeBindings{err: errors.New("db down")}, ok,
			"unavailable", access.Unavailable, access.Resource{Type: "connector", ID: connA}, "", 0},
		{"cap read down fails closed", fakeBindings{byKey: bound.byKey, ttlErr: errors.New("db down")}, ok,
			"unavailable", access.Unavailable, access.Resource{Type: "agent_client", ID: agentA}, orgA, 0},
		{"ok returns the org cap", bound, ok,
			"ok", access.Permit, access.Resource{Type: "agent_client", ID: agentA}, orgA, 15 * time.Minute},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			sink := &captureSink{}
			w := Workloads{
				Store: tc.store,
				Audit: sink,
				Meter: sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test"),
			}
			got, err := w.Admit(context.Background(), tc.attempt)

			if tc.reason == "ok" {
				if err != nil || got != tc.wantCap {
					t.Fatalf("Admit = (%v, %v), want (%v, nil)", got, err, tc.wantCap)
				}
			} else if err == nil || got != 0 {
				t.Fatalf("Admit = (%v, %v), want a refusal and no cap", got, err)
			}

			if len(sink.ds) != 1 {
				t.Fatalf("decisions = %d, want exactly 1", len(sink.ds))
			}
			d := sink.ds[0]
			if d.Action.Pattern != "agent.exchange" || d.Reason != tc.reason || d.Outcome != tc.outcome || d.Resource != tc.resource {
				t.Errorf("decision = %+v %q %q %+v, want agent.exchange %q %q %+v",
					d.Action, d.Reason, d.Outcome, d.Resource, tc.reason, tc.outcome, tc.resource)
			}
			if d.Allowed != (tc.outcome == access.Permit) || d.ID == "" || d.At.IsZero() {
				t.Errorf("decision allowed=%v id=%q at=%v", d.Allowed, d.ID, d.At)
			}
			var org string
			if d.Subject != nil {
				org = d.Subject.OrgID
				if err := d.Subject.Valid(); err != nil {
					t.Errorf("subject %+v not representable: %v", d.Subject, err)
				}
			}
			if org != tc.wantOrg {
				t.Errorf("decision org = %q, want %q", org, tc.wantOrg)
			}

			outcome := "deny"
			if tc.reason == "ok" {
				outcome = "allow"
			}
			if n := exchangeCount(t, reader, outcome, tc.reason); n != 1 {
				t.Errorf("exchanges{outcome=%s,reason=%s} = %d, want 1", outcome, tc.reason, n)
			}
		})
	}
}

// TestAdmit_NoTokenAtRest: the audit record is stored and the span is
// exported, so neither may carry the upstream token, even when an error the
// verifier or the database returned quotes it.
func TestAdmit_NoTokenAtRest(t *testing.T) {
	const raw = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzdmMifQ.QURNSVQtQVQtUkVTVA"
	spans := tracetest.NewSpanRecorder()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	client := "agent:11111111-1111-1111-1111-111111111111:aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
	bound := WorkloadBinding{OrgID: "11111111-1111-1111-1111-111111111111", ClientID: client,
		ConnectorID: "oidc-a", Subject: "svc", Audience: "my-api"}
	leak := errors.New("quoting " + raw)
	cases := map[string]struct {
		b fakeBindings
		a dex.WorkloadAttempt
	}{
		"verifier error": {fakeBindings{}, dex.WorkloadAttempt{ConnectorID: "oidc-a", ClientID: client, Err: leak}},
		"store error":    {fakeBindings{err: leak}, dex.WorkloadAttempt{ConnectorID: "oidc-a", ClientID: client, Subject: "svc", Audience: []string{"my-api"}, Expiry: time.Now().Add(time.Hour)}},
		"org cap error": {fakeBindings{byKey: map[[2]string]WorkloadBinding{{"oidc-a", "svc"}: bound}, ttlErr: leak},
			dex.WorkloadAttempt{ConnectorID: "oidc-a", ClientID: client, Subject: "svc", Audience: []string{"my-api"}, Expiry: time.Now().Add(time.Hour)}},
		"admitted": {fakeBindings{byKey: map[[2]string]WorkloadBinding{{"oidc-a", "svc"}: bound}},
			dex.WorkloadAttempt{ConnectorID: "oidc-a", ClientID: client, Subject: "svc", Audience: []string{"my-api"}, Expiry: time.Now().Add(time.Hour)}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			sink := &captureSink{}
			_, _ = Workloads{Store: tc.b, Audit: sink, Meter: noop.NewMeterProvider().Meter("t")}.Admit(context.Background(), tc.a)
			if len(sink.ds) != 1 {
				t.Fatalf("decisions = %d, want 1", len(sink.ds))
			}
			rec, err := json.Marshal(sink.ds[0])
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(rec), raw) || strings.Contains(fmt.Sprintf("%+v", sink.ds[0]), raw) {
				t.Errorf("audit record carries the token: %s", rec)
			}
		})
	}
	for _, s := range spans.Ended() {
		if text := fmt.Sprintf("%v %v %v", s.Status(), s.Attributes(), s.Events()); strings.Contains(text, raw) {
			t.Errorf("span %s carries the token: %s", s.Name(), text)
		}
	}
	if len(spans.Ended()) != len(cases) {
		t.Fatalf("spans = %d, want %d; the scan proved nothing", len(spans.Ended()), len(cases))
	}
}

package dex

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// The wrap opens spanExchange and, around the verifier, spanVerify; the
// verifier adds jwt.alg and workload.verify_reason to the span it finds in its
// context rather than opening its own.
const (
	spanExchange = "dex.workload.exchange"
	spanVerify   = "dex.workload.verify"
)

// DefaultMetricPrefix names the workload metrics and tracer when Config sets
// none.
const DefaultMetricPrefix = "axa.identity"

func workloadTracer(prefix string) trace.Tracer {
	return otel.Tracer(strings.ReplaceAll(prefix, ".", "/"))
}

// Every label below is a closed set: no metric may carry an org, client,
// connector, subject, audience, issuer, kid or token, so the
// recorder takes these types rather than strings a caller could fill in.

type verifyResult string

const (
	verifyOK   verifyResult = "ok"
	verifyFail verifyResult = "fail"
)

type verifyReason string

const (
	verifyReasonSize              verifyReason = "size"
	verifyReasonTyp               verifyReason = "typ"
	verifyReasonAlg               verifyReason = "alg"
	verifyReasonSignature         verifyReason = "signature"
	verifyReasonClaims            verifyReason = "claims"
	verifyReasonWeakKey           verifyReason = "weak_key"
	verifyReasonConnector         verifyReason = "connector"
	verifyReasonIssuerUnreachable verifyReason = "issuer_unreachable"
	verifyReasonMalformed         verifyReason = "malformed"
)

type jwksOutcome string

const (
	jwksOK          jwksOutcome = "ok"
	jwksError       jwksOutcome = "error"
	jwksRateLimited jwksOutcome = "rate_limited"
)

type jwksTrigger string

const (
	jwksFirst      jwksTrigger = "first"
	jwksExpired    jwksTrigger = "expired"
	jwksUnknownKid jwksTrigger = "unknown_kid"
)

// boundBy names the limit that set an exchanged token's expiry.
type boundBy string

const (
	boundByUpstream boundBy = "upstream"
	boundByServer   boundBy = "server"
	boundByOrg      boundBy = "org"
)

// workloadRecorder is the one way the verifier and the exchange record
// signals, so both streams emit the same instruments and tests can assert on a
// fake.
type workloadRecorder interface {
	verifyDone(ctx context.Context, r verifyResult, d time.Duration)
	verifyFailed(ctx context.Context, reason verifyReason)
	jwksFetched(ctx context.Context, o jwksOutcome, t jwksTrigger)
	tokenIssued(ctx context.Context, lifetime time.Duration, by boundBy)
}

// noopRecorder is the recorder when Config.Meter is nil.
type noopRecorder struct{}

func (noopRecorder) verifyDone(context.Context, verifyResult, time.Duration) {}
func (noopRecorder) verifyFailed(context.Context, verifyReason)              {}
func (noopRecorder) jwksFetched(context.Context, jwksOutcome, jwksTrigger)   {}
func (noopRecorder) tokenIssued(context.Context, time.Duration, boundBy)     {}

var _ workloadRecorder = noopRecorder{}

// otelRecorder records to Config.Meter. Instrument creation fails only on an
// invalid name or unit, so New reports it rather than serving blind.
type otelRecorder struct {
	verifyDuration metric.Float64Histogram
	verifyFailures metric.Int64Counter
	jwksFetches    metric.Int64Counter
	tokenLifetime  metric.Float64Histogram
}

func newWorkloadRecorder(m metric.Meter, prefix string) (workloadRecorder, error) {
	if m == nil {
		return noopRecorder{}, nil
	}
	var (
		r   otelRecorder
		err error
	)
	if r.verifyDuration, err = m.Float64Histogram(prefix+".workload.verify_duration",
		metric.WithUnit("s"), metric.WithDescription("Time to verify an org IdP token in a workload exchange")); err != nil {
		return nil, fmt.Errorf("dex: workload metrics: %w", err)
	}
	if r.verifyFailures, err = m.Int64Counter(prefix+".workload.verify_failures",
		metric.WithDescription("Org IdP tokens refused by verification, by reason")); err != nil {
		return nil, fmt.Errorf("dex: workload metrics: %w", err)
	}
	if r.jwksFetches, err = m.Int64Counter(prefix+".workload.jwks_fetches",
		metric.WithDescription("Org IdP JWKS fetches, by outcome and what triggered them")); err != nil {
		return nil, fmt.Errorf("dex: workload metrics: %w", err)
	}
	if r.tokenLifetime, err = m.Float64Histogram(prefix+".workload.token_lifetime",
		metric.WithUnit("s"), metric.WithDescription("Lifetime of exchanged agent tokens, by the limit that set it")); err != nil {
		return nil, fmt.Errorf("dex: workload metrics: %w", err)
	}
	return r, nil
}

func (r otelRecorder) verifyDone(ctx context.Context, res verifyResult, d time.Duration) {
	r.verifyDuration.Record(ctx, d.Seconds(), metric.WithAttributes(attribute.String("result", string(res))))
}

func (r otelRecorder) verifyFailed(ctx context.Context, reason verifyReason) {
	r.verifyFailures.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", string(reason))))
}

func (r otelRecorder) jwksFetched(ctx context.Context, o jwksOutcome, t jwksTrigger) {
	r.jwksFetches.Add(ctx, 1, metric.WithAttributes(
		attribute.String("outcome", string(o)), attribute.String("trigger", string(t))))
}

func (r otelRecorder) tokenIssued(ctx context.Context, lifetime time.Duration, by boundBy) {
	r.tokenLifetime.Record(ctx, lifetime.Seconds(), metric.WithAttributes(attribute.String("bound_by", string(by))))
}

var _ workloadRecorder = otelRecorder{}

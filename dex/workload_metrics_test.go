package dex

import (
	"context"
	"slices"
	"testing"
	"time"

	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
)

// namingMeter records the instruments a recorder asks for; identity has no
// otel SDK to read values back with, and the names are what dashboards and
// alerts key on.
type namingMeter struct {
	noop.Meter
	names []string
}

func (m *namingMeter) Int64Counter(name string, opts ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	m.names = append(m.names, name)
	return m.Meter.Int64Counter(name, opts...)
}

func (m *namingMeter) Float64Histogram(name string, opts ...metric.Float64HistogramOption) (metric.Float64Histogram, error) {
	m.names = append(m.names, name)
	return m.Meter.Float64Histogram(name, opts...)
}

func TestNewWorkloadRecorder(t *testing.T) {
	r, err := newWorkloadRecorder(nil, DefaultMetricPrefix)
	if err != nil {
		t.Fatalf("nil meter: %v", err)
	}
	if _, ok := r.(noopRecorder); !ok {
		t.Fatalf("nil meter gave %T, want noopRecorder", r)
	}

	m := &namingMeter{}
	r, err = newWorkloadRecorder(m, "armornet.identity")
	if err != nil {
		t.Fatalf("meter: %v", err)
	}
	want := []string{
		"armornet.identity.workload.jwks_fetches",
		"armornet.identity.workload.token_lifetime",
		"armornet.identity.workload.verify_duration",
		"armornet.identity.workload.verify_failures",
	}
	slices.Sort(m.names)
	if !slices.Equal(m.names, want) {
		t.Fatalf("instruments = %v, want %v", m.names, want)
	}

	ctx := context.Background()
	r.verifyDone(ctx, verifyOK, time.Millisecond)
	r.verifyFailed(ctx, verifyReasonAlg)
	r.jwksFetched(ctx, jwksRateLimited, jwksUnknownKid)
	r.tokenIssued(ctx, time.Hour, boundByServer)
}

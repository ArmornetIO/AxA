package dex

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	dexserver "github.com/ArmornetIO/axa/internal/dex/server"
)

func TestNew_MissingIssuerURL(t *testing.T) {
	_, err := New(Config{})
	if err == nil {
		t.Fatal("expected error for empty IssuerURL, got nil")
	}
}

func TestNew_DefaultsApplied(t *testing.T) {
	srv, err := New(Config{IssuerURL: "https://api.example.com/dex"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv.cfg.RotateKeysAfter != 6*time.Hour {
		t.Errorf("RotateKeysAfter = %v, want 6h", srv.cfg.RotateKeysAfter)
	}
	if srv.cfg.IDTokensValidFor != 24*time.Hour {
		t.Errorf("IDTokensValidFor = %v, want 24h", srv.cfg.IDTokensValidFor)
	}
}

func TestNew_ExplicitDurationsPreserved(t *testing.T) {
	srv, err := New(Config{
		IssuerURL:        "https://api.example.com/dex",
		RotateKeysAfter:  12 * time.Hour,
		IDTokensValidFor: 48 * time.Hour,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv.cfg.RotateKeysAfter != 12*time.Hour {
		t.Errorf("RotateKeysAfter = %v, want 12h", srv.cfg.RotateKeysAfter)
	}
	if srv.cfg.IDTokensValidFor != 48*time.Hour {
		t.Errorf("IDTokensValidFor = %v, want 48h", srv.cfg.IDTokensValidFor)
	}
}

func TestNew_TokenTTLShorterThanRotation_Rejected(t *testing.T) {
	_, err := New(Config{
		IssuerURL:        "https://api.example.com/dex",
		RotateKeysAfter:  24 * time.Hour,
		IDTokensValidFor: 1 * time.Hour,
	})
	if err == nil {
		t.Fatal("expected error when IDTokensValidFor < RotateKeysAfter")
	}
}

func TestNew_BrokerNonNilBeforeStart(t *testing.T) {
	srv, err := New(Config{IssuerURL: "https://api.example.com/dex"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if srv.Broker() == nil {
		t.Error("Broker() should be non-nil immediately after New()")
	}
}

func TestNew_WorkloadTokenTTL(t *testing.T) {
	admit := func(context.Context, WorkloadAttempt) (time.Duration, error) { return 0, nil }
	cases := []struct {
		name     string
		workload func(context.Context, WorkloadAttempt) (time.Duration, error)
		ttl      time.Duration
		idTTL    time.Duration
		wantErr  bool
	}{
		{name: "exchange off ignores ttl", workload: nil, ttl: 0},
		{name: "exchange off ignores ttl over id ttl", workload: nil, ttl: 48 * time.Hour},
		{name: "default within id ttl", workload: admit, ttl: time.Hour},
		{name: "equal to id ttl", workload: admit, ttl: 24 * time.Hour},
		{name: "zero", workload: admit, ttl: 0, wantErr: true},
		{name: "negative", workload: admit, ttl: -time.Minute, wantErr: true},
		{name: "over default id ttl", workload: admit, ttl: 25 * time.Hour, wantErr: true},
		{name: "over explicit id ttl", workload: admit, ttl: 7 * time.Hour, idTTL: 6 * time.Hour, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Config{
				IssuerURL:        "https://api.example.com/dex",
				RotateKeysAfter:  time.Hour,
				IDTokensValidFor: tc.idTTL,
				Workload:         tc.workload,
				WorkloadTokenTTL: tc.ttl,
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("New: err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// Start order is the usual reason every connector fails, so that one error is
// waited out; anything else, and a wait that has run its course, must return.
func TestAwaitConnectors(t *testing.T) {
	wait := ConnectorWait{Timeout: 10 * time.Second, Initial: time.Second, Max: 4 * time.Second}
	allFailed := fmt.Errorf("server: %w (1/1)", dexserver.ErrAllConnectorsFailed)
	badConfig := errors.New("bad DSN")

	for name, tc := range map[string]struct {
		wait    ConnectorWait
		errs    []error // one per attempt; the last repeats
		slept   []time.Duration
		wantErr error
	}{
		"up on the third attempt":   {wait, []error{allFailed, allFailed, nil}, []time.Duration{time.Second, 2 * time.Second}, nil},
		"another error returns now": {wait, []error{badConfig}, nil, badConfig},
		"delay doubles to the cap, and the total stops at the timeout": {wait, []error{allFailed},
			[]time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 3 * time.Second}, dexserver.ErrAllConnectorsFailed},
		"negative timeout never waits": {ConnectorWait{Timeout: -1, Initial: time.Second, Max: time.Second}, []error{allFailed}, nil, dexserver.ErrAllConnectorsFailed},
	} {
		t.Run(name, func(t *testing.T) {
			var slept []time.Duration
			attempt := 0
			_, err := awaitConnectors(context.Background(), tc.wait, func(d time.Duration) { slept = append(slept, d) }, func() (int, error) {
				e := tc.errs[min(attempt, len(tc.errs)-1)]
				attempt++
				return attempt, e
			})
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Errorf("err = %v, want %v", err, tc.wantErr)
			}
			if !slices.Equal(slept, tc.slept) {
				t.Errorf("slept %v, want %v", slept, tc.slept)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := awaitConnectors(ctx, wait, func(time.Duration) { t.Error("slept after cancel") }, func() (int, error) { return 0, allFailed }); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled wait returned %v", err)
	}
}

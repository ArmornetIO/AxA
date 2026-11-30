package dex

import (
	"context"
	"testing"
	"time"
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

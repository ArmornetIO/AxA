package secrets

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Config builds a Broker. Every field is required.
type Config struct {
	Stores   map[string]Store
	Mappings map[string]Mapping
	Grants   Grants
	Recorder Recorder
}

// Broker authorizes, records, then reads, in that order.
//
// @aag component=secrets-broker
// @aag layer=core
// @aag boundary=internal
// @aag description=Secrets broker — asks its Grants seam (a table, a remote policy service or the access pipeline) whether a proven caller may read, fails closed when that cannot answer, records the attempt before reading the upstream store and the outcome after, and withholds a value whose read it could not record
// @aag handles-data=auth-tokens,encryption-keys
// @aag participates-in=secret-read-flow
type Broker struct {
	stores   map[string]Store
	recorder Recorder

	mu       sync.RWMutex
	mappings map[string]Mapping
	grants   Grants
}

func New(cfg Config) (*Broker, error) {
	if cfg.Recorder == nil {
		return nil, errors.New("secrets: a Recorder is required")
	}
	if cfg.Grants == nil {
		return nil, errors.New("secrets: Grants are required")
	}
	b := &Broker{stores: cfg.Stores, recorder: cfg.Recorder}
	if err := b.Replace(cfg.Mappings, cfg.Grants); err != nil {
		return nil, err
	}
	return b, nil
}

// Replace swaps mappings and grants atomically for a pushed config. A mapping
// to an unconfigured store is rejected and the old config stays.
func (b *Broker) Replace(m map[string]Mapping, g Grants) error {
	if g == nil {
		return errors.New("secrets: Grants are required")
	}
	for name, mp := range m {
		if _, ok := b.stores[mp.Store]; !ok {
			return fmt.Errorf("secrets: mapping %q names unknown store %q", name, mp.Store)
		}
	}
	b.mu.Lock()
	b.mappings, b.grants = m, g
	b.mu.Unlock()
	return nil
}

// Get returns the value of name for c. It returns ErrRefused, ErrUnavailable
// or ErrRecord; no other error reaches the caller.
func (b *Broker) Get(ctx context.Context, c Caller, name string) (Value, error) {
	b.mu.RLock()
	mp, known := b.mappings[name]
	grants := b.grants
	b.mu.RUnlock()

	// Asked off the lock (it may be a network call) and for unmapped names
	// too. Unavailable wins over unmapped: an outage that answered "refused"
	// only for unmapped names would say which names exist.
	allow := grants.Allowed(ctx, c, name)

	rec := Record{ID: newID(), Kind: KindRead, Caller: c, Secret: name, Store: mp.Store}
	// A refused or failed read releases nothing, so its record is best effort.
	// Only the records that come before a release are checked.
	switch {
	case allow != nil && !errors.Is(allow, ErrRefused):
		_ = b.record(ctx, rec, OutcomeFailed, ReasonPolicyUnavailable)
		return Value{}, ErrUnavailable
	case allow != nil || !known:
		_ = b.record(ctx, rec, OutcomeRefused, ReasonNoGrant)
		return Value{}, ErrRefused
	}
	if err := b.record(ctx, rec, OutcomeRequested, ""); err != nil {
		return Value{}, ErrRecord
	}

	v, err := b.stores[mp.Store].Read(ctx, mp.Location)
	switch {
	case errors.Is(err, ErrUnavailable) || errors.Is(err, context.DeadlineExceeded):
		_ = b.record(ctx, rec, OutcomeFailed, ReasonStoreUnavailable)
		return Value{}, ErrUnavailable
	case err != nil:
		_ = b.record(ctx, rec, OutcomeFailed, ReasonStoreRefused)
		return Value{}, ErrRefused
	}
	// The value was read, so a failed outcome record withholds it rather than
	// serving an access the log cannot show.
	if err := b.record(ctx, rec, OutcomeServed, ""); err != nil {
		return Value{}, ErrRecord
	}
	return Value{Bytes: v, Refresh: mp.Refresh}, nil
}

// RecordRefusal records a request refused before it reached the broker, such
// as a bad credential, so every refusal is in the same record.
func (b *Broker) RecordRefusal(ctx context.Context, c Caller, name string, reason Reason) {
	_ = b.record(ctx, Record{ID: newID(), Kind: KindRead, Caller: c, Secret: name}, OutcomeRefused, reason)
}

func (b *Broker) record(ctx context.Context, r Record, o Outcome, why Reason) error {
	r.Outcome, r.Reason, r.At = o, why, time.Now().UTC()
	return b.recorder.Record(ctx, r)
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

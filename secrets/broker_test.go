package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRecorder struct {
	mu     sync.Mutex
	recs   []Record
	failOn Outcome
}

func (f *fakeRecorder) Record(_ context.Context, r Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Outcome == f.failOn {
		return errors.New("disk full")
	}
	f.recs = append(f.recs, r)
	return nil
}

func (f *fakeRecorder) all() []Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Record(nil), f.recs...)
}

// fakeStore fails the test if it is read before the attempt is on record.
type fakeStore struct {
	t      *testing.T
	rec    *fakeRecorder
	values map[string]string
	err    error

	mu    sync.Mutex
	reads int
}

func (s *fakeStore) Read(_ context.Context, loc string) ([]byte, error) {
	s.mu.Lock()
	s.reads++
	s.mu.Unlock()
	if s.rec != nil {
		recs := s.rec.all()
		if len(recs) == 0 || recs[len(recs)-1].Outcome != OutcomeRequested {
			s.t.Errorf("store read before the attempt was recorded: %+v", recs)
		}
	}
	if s.err != nil {
		return nil, s.err
	}
	return []byte(s.values[loc]), nil
}
func (s *fakeStore) List(context.Context) ([]Entry, error) { return nil, nil }

func (s *fakeStore) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

func caller(subject string) Caller { return Caller{Kind: Workload, Subject: subject} }

func newBroker(t *testing.T, st Store, rec Recorder, m map[string]Mapping, g Grants) *Broker {
	t.Helper()
	b, err := New(Config{Stores: map[string]Store{"gcp": st}, Mappings: m, Grants: g, Recorder: rec})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGrantMatrix(t *testing.T) {
	rec := &fakeRecorder{}
	st := &fakeStore{t: t, rec: rec, values: map[string]string{"loc/a": "va", "loc/b": "vb", "loc/c": "vc"}}
	every15 := Refresh{Interval: 15 * time.Minute}
	m := map[string]Mapping{
		"a": {Store: "gcp", Location: "loc/a", Refresh: every15},
		"b": {Store: "gcp", Location: "loc/b"},
		"c": {Store: "gcp", Location: "loc/c"},
	}
	grants := []Grant{
		{Subject: "ns/x/sa/one", Secret: "a"},
		{Subject: "ns/x/sa/one", Secret: "b"},
		{Subject: "ns/y/sa/two", Secret: "b"},
	}
	b := newBroker(t, st, rec, m, NewGrantTable(grants...))
	granted := map[Grant]bool{}
	for _, g := range grants {
		granted[g] = true
	}

	for _, subj := range []string{"ns/x/sa/one", "ns/y/sa/two", "ns/z/sa/three", ""} {
		for _, name := range []string{"a", "b", "c"} {
			v, err := b.Get(context.Background(), caller(subj), name)
			if granted[Grant{subj, name}] {
				if err != nil || string(v.Bytes) != "v"+name || v.Refresh != m[name].Refresh {
					t.Errorf("%s/%s: got %q %v, %v", subj, name, v.Bytes, v.Refresh, err)
				}
				continue
			}
			if err != ErrRefused || v.Bytes != nil {
				t.Errorf("%s/%s: got %q, %v; want refused with no value", subj, name, v.Bytes, err)
			}
		}
	}
	// One read per granted pair; nothing else reached the store.
	if st.readCount() != len(grants) {
		t.Errorf("store reads = %d, want %d", st.readCount(), len(grants))
	}
}

func TestUnknownNameAndNoGrantLookAlike(t *testing.T) {
	rec := &fakeRecorder{}
	st := &fakeStore{t: t, values: map[string]string{"loc/a": "va"}}
	b := newBroker(t, st, rec,
		map[string]Mapping{"a": {Store: "gcp", Location: "loc/a"}},
		NewGrantTable(Grant{Subject: "ns/x/sa/one", Secret: "a"}, Grant{Subject: "ns/x/sa/two", Secret: "ghost"}))

	_, errNoGrant := b.Get(context.Background(), caller("ns/x/sa/two"), "a")
	_, errUnknown := b.Get(context.Background(), caller("ns/x/sa/two"), "ghost")
	if errNoGrant != ErrRefused || errUnknown != ErrRefused {
		t.Fatalf("no grant: %v; unknown: %v; want both ErrRefused", errNoGrant, errUnknown)
	}
	recs := rec.all()
	if len(recs) != 2 {
		t.Fatalf("records = %+v", recs)
	}
	for _, r := range recs {
		if r.Outcome != OutcomeRefused || r.Reason != ReasonNoGrant || r.Kind != KindRead || r.ID == "" || r.At.IsZero() {
			t.Errorf("record = %+v, want refused no_grant", r)
		}
	}
	if st.readCount() != 0 {
		t.Error("a refused request reached the store")
	}
}

func TestRecordFailures(t *testing.T) {
	m := map[string]Mapping{"a": {Store: "gcp", Location: "loc/a"}}
	g := NewGrantTable(Grant{Subject: "ns/x/sa/one", Secret: "a"})

	t.Run("first record fails, store untouched", func(t *testing.T) {
		st := &fakeStore{t: t, values: map[string]string{"loc/a": "va"}}
		b := newBroker(t, st, &fakeRecorder{failOn: OutcomeRequested}, m, g)
		v, err := b.Get(context.Background(), caller("ns/x/sa/one"), "a")
		if err != ErrRecord || v.Bytes != nil {
			t.Fatalf("got %q, %v; want ErrRecord", v.Bytes, err)
		}
		if st.readCount() != 0 {
			t.Fatal("store read without a record")
		}
	})

	t.Run("outcome record fails, value withheld", func(t *testing.T) {
		st := &fakeStore{t: t, values: map[string]string{"loc/a": "va"}}
		b := newBroker(t, st, &fakeRecorder{failOn: OutcomeServed}, m, g)
		v, err := b.Get(context.Background(), caller("ns/x/sa/one"), "a")
		if err != ErrRecord || v.Bytes != nil {
			t.Fatalf("got %q, %v; want ErrRecord and no value", v.Bytes, err)
		}
	})
}

func TestStoreErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		storeErr error
		want     error
		reason   Reason
	}{
		"unavailable": {fmt.Errorf("throttled: %w", ErrUnavailable), ErrUnavailable, ReasonStoreUnavailable},
		"deadline":    {context.DeadlineExceeded, ErrUnavailable, ReasonStoreUnavailable},
		"permanent":   {errors.New("upstream says loc/a is not found"), ErrRefused, ReasonStoreRefused},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &fakeRecorder{}
			b := newBroker(t, &fakeStore{t: t, rec: rec, err: tc.storeErr}, rec,
				map[string]Mapping{"a": {Store: "gcp", Location: "loc/a"}},
				NewGrantTable(Grant{Subject: "ns/x/sa/one", Secret: "a"}))
			_, err := b.Get(context.Background(), caller("ns/x/sa/one"), "a")
			if err != tc.want {
				t.Fatalf("err = %v, want exactly %v", err, tc.want)
			}
			recs := rec.all()
			if len(recs) != 2 || recs[0].Outcome != OutcomeRequested || recs[1].Outcome != OutcomeFailed || recs[1].Reason != tc.reason {
				t.Fatalf("records = %+v, want requested then failed/%s", recs, tc.reason)
			}
			if recs[0].ID != recs[1].ID || recs[1].Store != "gcp" {
				t.Errorf("records do not describe one access: %+v", recs)
			}
		})
	}
}

func TestValueNeverPrints(t *testing.T) {
	const secret = "hunter2-SECRET"
	v := Value{Bytes: []byte(secret), Refresh: Refresh{EveryUse: true}}
	leaks := func(s string) bool {
		return strings.Contains(s, secret) || strings.Contains(s, fmt.Sprintf("%x", secret)) ||
			strings.Contains(s, fmt.Sprint([]byte(secret)))
	}

	for _, verb := range []string{"%v", "%s", "%q", "%#v", "%+v", "%x", "%d"} {
		for _, arg := range []any{v, &v, struct{ V Value }{v}, []Value{v}} {
			if out := fmt.Sprintf(verb, arg); leaks(out) {
				t.Errorf("Sprintf(%s, %T) = %s", verb, arg, out)
			}
		}
	}
	if out := fmt.Errorf("wrap: %v", v).Error(); leaks(out) {
		t.Errorf("error = %s", out)
	}

	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
		slog.New(h).Info("read", "value", v, slog.Any("ptr", &v), slog.Group("g", "value", v))
	}
	if out := buf.String(); leaks(out) || !strings.Contains(out, redacted) {
		t.Errorf("slog output = %s", out)
	}
}

func TestReplace(t *testing.T) {
	rec := &fakeRecorder{}
	st := &fakeStore{t: t, values: map[string]string{"loc/x": "x", "loc/y": "y"}}
	cfgX := map[string]Mapping{"s": {Store: "gcp", Location: "loc/x"}}
	grantX := NewGrantTable(Grant{Subject: "ns/a/sa/a", Secret: "s"})
	cfgY := map[string]Mapping{"s": {Store: "gcp", Location: "loc/y"}}
	grantY := NewGrantTable(Grant{Subject: "ns/b/sa/b", Secret: "s"})
	b := newBroker(t, st, rec, cfgX, grantX)
	ctx := context.Background()

	if err := b.Replace(map[string]Mapping{"s": {Store: "vault", Location: "loc/y"}}, grantY); err == nil {
		t.Fatal("Replace accepted a mapping to an unknown store")
	}
	if err := b.Replace(cfgY, nil); err == nil {
		t.Fatal("Replace accepted nil grants")
	}
	if v, err := b.Get(ctx, caller("ns/a/sa/a"), "s"); err != nil || string(v.Bytes) != "x" {
		t.Fatalf("a rejected Replace changed the config: %q, %v", v.Bytes, err)
	}

	// Under X only a reads, from loc/x; under Y only b, from loc/y. Seeing
	// a's grant with Y's mapping would mean a torn swap. Run with -race.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for _, who := range []struct{ subj, want string }{{"ns/a/sa/a", "x"}, {"ns/b/sa/b", "y"}} {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				v, err := b.Get(ctx, caller(who.subj), "s")
				if err == nil && string(v.Bytes) != who.want {
					t.Errorf("%s read %q: grant and mapping from different configs", who.subj, v.Bytes)
					return
				}
				if err != nil && err != ErrRefused {
					t.Errorf("%s: %v", who.subj, err)
					return
				}
			}
		})
	}
	for i := range 200 {
		var err error
		if i%2 == 0 {
			err = b.Replace(cfgY, grantY)
		} else {
			err = b.Replace(cfgX, grantX)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()

	if err := b.Replace(cfgY, grantY); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Get(ctx, caller("ns/a/sa/a"), "s"); err != ErrRefused {
		t.Errorf("old grant still honoured after Replace: %v", err)
	}
	if v, err := b.Get(ctx, caller("ns/b/sa/b"), "s"); err != nil || string(v.Bytes) != "y" {
		t.Errorf("new config not served: %q, %v", v.Bytes, err)
	}
}

func TestNewValidates(t *testing.T) {
	st := map[string]Store{"gcp": &fakeStore{t: t}}
	g := NewGrantTable()
	for name, cfg := range map[string]Config{
		"no recorder":   {Stores: st, Grants: g},
		"no grants":     {Stores: st, Recorder: &fakeRecorder{}},
		"unknown store": {Stores: st, Grants: g, Recorder: &fakeRecorder{}, Mappings: map[string]Mapping{"a": {Store: "aws"}}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRecordRefusal(t *testing.T) {
	rec := &fakeRecorder{}
	b := newBroker(t, &fakeStore{t: t}, rec, nil, NewGrantTable())
	b.RecordRefusal(context.Background(), Caller{}, "a", ReasonBadCredential)
	recs := rec.all()
	if len(recs) != 1 || recs[0].Outcome != OutcomeRefused || recs[0].Reason != ReasonBadCredential || recs[0].Secret != "a" {
		t.Fatalf("records = %+v", recs)
	}
}

func TestGrantTableExactMatch(t *testing.T) {
	g := NewGrantTable(Grant{Subject: "ns/x/sa/one", Secret: "a"})
	for _, tc := range []struct {
		subj, name string
		want       bool
	}{
		{"ns/x/sa/one", "a", true},
		{"ns/x/sa/one", "A", false},
		{"ns/x/sa/on", "a", false},
		{"ns/x/sa/one", "", false},
		{"", "a", false},
	} {
		if got := g.Allowed(context.Background(), caller(tc.subj), tc.name) == nil; got != tc.want {
			t.Errorf("Allowed(%q, %q) = %v", tc.subj, tc.name, got)
		}
	}
}

// stubGrants answers err and counts its asks. block, when set, holds every
// ask until it is closed.
type stubGrants struct {
	err   error
	block chan struct{}
	asks  chan struct{}
}

func (g *stubGrants) Allowed(context.Context, Caller, string) error {
	if g.asks != nil {
		g.asks <- struct{}{}
	}
	if g.block != nil {
		<-g.block
	}
	return g.err
}

func TestBrokerGrants(t *testing.T) {
	m := map[string]Mapping{"a": {Store: "gcp", Location: "loc/a"}}
	for name, tc := range map[string]struct {
		grant   error
		secret  string
		want    error
		outcome Outcome
		reason  Reason
	}{
		"permit mapped":        {nil, "a", nil, OutcomeServed, ""},
		"permit unmapped":      {nil, "ghost", ErrRefused, OutcomeRefused, ReasonNoGrant},
		"refuse mapped":        {ErrRefused, "a", ErrRefused, OutcomeRefused, ReasonNoGrant},
		"refuse unmapped":      {fmt.Errorf("no: %w", ErrRefused), "ghost", ErrRefused, OutcomeRefused, ReasonNoGrant},
		"unavailable mapped":   {ErrUnavailable, "a", ErrUnavailable, OutcomeFailed, ReasonPolicyUnavailable},
		"unavailable unmapped": {ErrUnavailable, "ghost", ErrUnavailable, OutcomeFailed, ReasonPolicyUnavailable},
		"unknown error mapped": {errors.New("boom"), "a", ErrUnavailable, OutcomeFailed, ReasonPolicyUnavailable},
		"unknown unmapped":     {errors.New("boom"), "ghost", ErrUnavailable, OutcomeFailed, ReasonPolicyUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &fakeRecorder{}
			g := &stubGrants{err: tc.grant, asks: make(chan struct{}, 4)}
			st := &fakeStore{t: t, values: map[string]string{"loc/a": "va"}}
			b := newBroker(t, st, rec, m, g)
			_, err := b.Get(context.Background(), caller("ns/x/sa/one"), tc.secret)
			if err != tc.want {
				t.Fatalf("err = %v, want exactly %v", err, tc.want)
			}
			if n := len(g.asks); n != 1 {
				t.Errorf("grants asked %d times, want 1", n)
			}
			recs := rec.all()
			last := recs[len(recs)-1]
			if last.Outcome != tc.outcome || last.Reason != tc.reason {
				t.Errorf("last record = %+v, want %s/%s", last, tc.outcome, tc.reason)
			}
			if tc.want != nil && st.readCount() != 0 {
				t.Error("a read that was not permitted reached the store")
			}
		})
	}
}

// A grant check may be a network call, so it must not hold Replace out.
func TestReplaceNotBlocked(t *testing.T) {
	m := map[string]Mapping{"a": {Store: "gcp", Location: "loc/a"}}
	g := &stubGrants{block: make(chan struct{}), asks: make(chan struct{}, 1)}
	b := newBroker(t, &fakeStore{t: t}, &fakeRecorder{}, m, g)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = b.Get(context.Background(), caller("ns/x/sa/one"), "a")
	}()
	<-g.asks // Get is now inside Allowed
	replaced := make(chan error, 1)
	go func() { replaced <- b.Replace(m, NewGrantTable()) }()
	select {
	case err := <-replaced:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Replace waited on a grant check in flight")
	}
	close(g.block)
	<-done
}

func TestParseRefresh(t *testing.T) {
	for in, want := range map[string]Refresh{
		"never":     {},
		"every_use": {EveryUse: true},
		"1m":        {Interval: time.Minute},
		"15m":       {Interval: 15 * time.Minute},
		"24h":       {Interval: 24 * time.Hour},
	} {
		got, err := ParseRefresh(in)
		if err != nil || got != want {
			t.Errorf("ParseRefresh(%q) = %+v, %v", in, got, err)
		}
		if back, _ := ParseRefresh(got.String()); back != got {
			t.Errorf("%q does not round-trip through String: %q", in, got.String())
		}
	}
	for _, in := range []string{"", "59s", "24h0m1s", "25h", "-5m", "0s", "always", "15"} {
		if _, err := ParseRefresh(in); err == nil {
			t.Errorf("ParseRefresh(%q) accepted", in)
		}
	}
}

func TestValueMarshalJSONRedacts(t *testing.T) {
	b, err := json.Marshal(struct{ V Value }{Value{Bytes: []byte("hunter2")}})
	if err != nil || strings.Contains(string(b), "aHVudGVyMg") || strings.Contains(string(b), "hunter2") {
		t.Fatalf("json.Marshal leaked the value: %s, %v", b, err)
	}
}

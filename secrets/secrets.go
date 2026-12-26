package secrets

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

var (
	// ErrRefused covers no grant, no such name and the wrong org alike, so a
	// caller cannot probe which secrets exist.
	ErrRefused = errors.New("secrets: refused")
	// ErrUnavailable is retryable: the store was unreachable or throttled.
	ErrUnavailable = errors.New("secrets: store unavailable")
	// ErrRecord means the access record could not be written, so nothing was read.
	ErrRecord = errors.New("secrets: record failed")
)

// Store reads one value from one upstream store. A transient failure wraps
// ErrUnavailable; any other error is treated as permanent.
//
// List returns metadata for every secret the store's identity may list, and
// never requests a value: a host reports what a store holds without holding
// more of it than its reads need. It is part of the one contract, not an
// optional second interface, so no store kind can quietly report nothing. A
// store whose identity may read but not list returns ErrListDenied.
type Store interface {
	Read(ctx context.Context, location string) ([]byte, error)
	List(ctx context.Context) ([]Entry, error)
}

// Entry is one secret's metadata. Location is at the secret level, with no
// version and no data key, so one secret is one entry however many mappings
// point into it. A zero time is one the store does not report.
type Entry struct {
	Location        string
	Tags            map[string]string
	Created         time.Time
	Changed         time.Time
	Rotated         time.Time
	RotationEnabled bool
	LastAccessed    time.Time
}

// ErrListDenied means the store's identity may not list it. The host still
// knows the secrets it maps, so it reports those alone rather than failing.
var ErrListDenied = errors.New("secrets: list denied")

// CallerKind says how a caller was proven.
type CallerKind string

const (
	Workload CallerKind = "workload"
	Agent    CallerKind = "agent"
)

// Caller is a proven identity. Subject is `ns/<namespace>/sa/<name>` for a
// workload, or whatever id the host verified for an agent.
type Caller struct {
	Kind    CallerKind
	Subject string
	Org     string
	Pod     string
}

// Verifier proves a caller from a bearer token. An error ends the request:
// no other proof is tried.
type Verifier interface {
	Verify(ctx context.Context, token string) (Caller, error)
}

// Grants decides whether a caller may read a named secret. It returns nil,
// ErrRefused or ErrUnavailable; the broker treats any other error as
// ErrUnavailable, so nothing defaults to permit. It is asked for names the
// broker does not map too, so timing cannot tell a caller which names exist.
type Grants interface {
	Allowed(ctx context.Context, c Caller, name string) error
}

// Recorder writes an access record. It must never be given a value.
type Recorder interface {
	Record(ctx context.Context, r Record) error
}

// Mapping ties a logical name to a location in one configured store.
type Mapping struct {
	Store    string
	Location string
	Refresh  Refresh
}

// Refresh says how long a consumer may keep a value. The zero value means
// never refetch.
type Refresh struct {
	EveryUse bool
	Interval time.Duration
}

const (
	minInterval = time.Minute
	maxInterval = 24 * time.Hour
)

// ParseRefresh reads "never", "every_use" or a duration from 1m to 24h.
func ParseRefresh(s string) (Refresh, error) {
	switch s {
	case "never":
		return Refresh{}, nil
	case "every_use":
		return Refresh{EveryUse: true}, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < minInterval || d > maxInterval {
		return Refresh{}, fmt.Errorf("secrets: refresh %q: want never, every_use or a duration from 1m to 24h", s)
	}
	return Refresh{Interval: d}, nil
}

func (r Refresh) String() string {
	switch {
	case r.EveryUse:
		return "every_use"
	case r.Interval > 0:
		return r.Interval.String()
	}
	return "never"
}

// Value is a secret value. It formats and logs as a placeholder, so passing
// one to a logger or an error by mistake leaks nothing.
type Value struct {
	Bytes   []byte
	Refresh Refresh
}

const redacted = "[secret redacted]"

func (Value) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }
func (Value) LogValue() slog.Value       { return slog.StringValue(redacted) }

// MarshalJSON redacts too: a JSON log handler given a struct holding a Value
// would otherwise emit its bytes as base64. Wire formats encode Bytes directly.
func (Value) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// RecordKind distinguishes a read from a configuration change.
type RecordKind string

const (
	KindRead         RecordKind = "read"
	KindConfigChange RecordKind = "config_change"
)

// Outcome of one access. OutcomeRequested is the record written before the
// store is read; a second record carries the final outcome.
type Outcome string

const (
	OutcomeRequested Outcome = "requested"
	OutcomeServed    Outcome = "served"
	OutcomeRefused   Outcome = "refused"
	OutcomeFailed    Outcome = "failed"
)

// Reason explains a refusal or failure to operators. The caller never sees it.
type Reason string

const (
	ReasonNoGrant          Reason = "no_grant"       // also an unknown name
	ReasonBadCredential    Reason = "bad_credential" // #nosec G101 -- an audit reason label, not a credential
	ReasonWrongOrg         Reason = "wrong_org"
	ReasonStoreUnavailable Reason = "store_unavailable"
	ReasonStoreRefused     Reason = "store_refused" // not found or permission denied upstream
	ReasonRecordFailed     Reason = "record_failed"
	// ReasonPolicyUnavailable is a grant check that could not answer.
	ReasonPolicyUnavailable Reason = "policy_unavailable"
)

// Record is one access record. It never holds a value.
type Record struct {
	ID      string
	Kind    RecordKind
	Caller  Caller
	Secret  string
	Store   string
	Outcome Outcome
	Reason  Reason
	At      time.Time
}

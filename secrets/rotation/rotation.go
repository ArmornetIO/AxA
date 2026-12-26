// Package rotation is the one shape every secret rotation takes: introduce a new
// value alongside the old, promote it to the one in use, then retire the old.
// A gate after each phase proves it worked before the next begins.
//
// What differs between secrets is only how two values can be accepted at once:
// two alternating database roles, a primary and a retired encryption key, a
// signing key and a verification list. Each of those is a Kind. The caller
// never learns which; it names a phase and a declaration, and runs the next
// phase only once the gate of the last one passes.
//
// The package is standard library only. Kinds that need a platform live in
// nested modules beside it: kube/pgroles rotates a Postgres password held in a
// Kubernetes Secret.
package rotation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// Phase is one step of a rotation.
type Phase string

const (
	Introduce Phase = "introduce"
	Promote   Phase = "promote"
	Retire    Phase = "retire"
	// Rollback returns dependents to the previous value. Valid only before
	// retire completes: after that the previous value is no longer accepted.
	Rollback Phase = "rollback"
)

// ParsePhase accepts only the four phases.
func ParsePhase(s string) (Phase, error) {
	switch p := Phase(s); p {
	case Introduce, Promote, Retire, Rollback:
		return p, nil
	}
	return "", fmt.Errorf("rotation: unknown phase %q", s)
}

// Annotations a kind writes on the Secrets it changes, so a phase re-sent after
// a lost connection recognises its own work and does nothing twice. The prefix
// is the publisher's domain, as Kubernetes asks of annotation keys.
const (
	AnnotationRun  = "armornet.io/rotation-run"
	AnnotationSlot = "armornet.io/rotation-slot"
)

// Location is one Kubernetes Secret a secret lives in. Role names what the kind
// uses it for ("admin", "url", "key").
type Location struct {
	Role      string
	Namespace string
	Secret    string
	Keys      []string
}

// Dependent is a Deployment that reads the secret and restarts on promote.
type Dependent struct {
	Namespace string
	Name      string
}

// Database is where a database password's login roles live.
type Database struct {
	Host  string
	Name  string
	Owner string
}

// Declaration is the secret a phase acts on, exactly as it was declared and
// reviewed. A kind takes every location from here and nowhere else.
type Declaration struct {
	// RunID is the rotation's id, stable across its phases.
	RunID       string
	SecretID    string
	Kind        string
	Environment string
	Locations   []Location
	Dependents  []Dependent
	Database    *Database
	// RootKey and Certificate are for a kind whose new key a person certifies
	// offline: the pinned root's public half, and the certificate an approver
	// attached for the new key after introduce published it.
	RootKey     string
	Certificate string
}

// Location returns the location declared with role.
func (d Declaration) Location(role string) (Location, error) {
	for _, l := range d.Locations {
		if l.Role == role {
			return l, nil
		}
	}
	return Location{}, fmt.Errorf("rotation: %s declares no %q location", d.SecretID, role)
}

// Fingerprints identify values without revealing them.
type Fingerprints struct {
	Previous string
	Next     string
}

// Result is what an action did. It never carries a value.
type Result struct {
	Detail       string
	Fingerprints Fingerprints
	// Published is public material a person must act on, such as a new key's
	// public half to certify offline.
	Published string
}

// GateResult is a phase's verdict. Pending is undecided, not failed: the
// caller asks again later, and Done/Total say how far along it is.
type GateResult struct {
	OK      bool
	Pending bool
	Detail  string
	Done    int64
	Total   int64
}

// Kind is one way of holding two accepted values at once.
type Kind interface {
	// Name is the kind as a declaration names it.
	Name() string
	// Phases lists the phases this kind acts in, in order. A phase it leaves
	// out has no action and no gate; the run moves straight past it.
	Phases() []Phase
	// Act performs a phase. It must be a no-op when the phase already ran for
	// d.RunID, so a re-sent phase changes nothing.
	Act(ctx context.Context, p Phase, d Declaration) (Result, error)
	// Gate proves a phase worked.
	Gate(ctx context.Context, p Phase, d Declaration) (GateResult, error)
}

// ErrPhaseNotSupported is returned for a phase a kind does not act in.
var ErrPhaseNotSupported = errors.New("rotation: phase not supported by this kind")

// Has reports whether k acts in p. Rollback is implied by promote.
func Has(k Kind, p Phase) bool {
	for _, q := range k.Phases() {
		if q == p || (p == Rollback && q == Promote) {
			return true
		}
	}
	return false
}

// Fingerprint identifies a secret value without revealing it: the first 12 hex
// characters of its SHA-256. Long enough to tell two values apart in a record,
// far too short to help an attacker who does not already hold the value.
func Fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:12]
}

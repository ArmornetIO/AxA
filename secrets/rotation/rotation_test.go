package rotation_test

import (
	"context"
	"regexp"
	"testing"

	"github.com/ArmornetIO/axa/secrets/rotation"
)

func TestParsePhaseAcceptsOnlyTheFourPhases(t *testing.T) {
	for _, s := range []string{"introduce", "promote", "retire", "rollback"} {
		if p, err := rotation.ParsePhase(s); err != nil || string(p) != s {
			t.Errorf("ParsePhase(%q) = %q, %v", s, p, err)
		}
	}
	for _, s := range []string{"", "Promote", "promote ", "delete", "retire;"} {
		if _, err := rotation.ParsePhase(s); err == nil {
			t.Errorf("ParsePhase(%q) accepted", s)
		}
	}
}

type phases []rotation.Phase

func (p phases) Name() string             { return "test" }
func (p phases) Phases() []rotation.Phase { return p }
func (p phases) Act(context.Context, rotation.Phase, rotation.Declaration) (rotation.Result, error) {
	return rotation.Result{}, nil
}
func (p phases) Gate(context.Context, rotation.Phase, rotation.Declaration) (rotation.GateResult, error) {
	return rotation.GateResult{}, nil
}

// Rollback undoes a promote, so a kind with no promote has nothing to roll back.
func TestRollbackExistsOnlyWherePromoteDoes(t *testing.T) {
	full := phases{rotation.Introduce, rotation.Promote, rotation.Retire}
	if !rotation.Has(full, rotation.Rollback) {
		t.Error("a kind that promotes must be able to roll back")
	}
	noPromote := phases{rotation.Introduce}
	if rotation.Has(noPromote, rotation.Rollback) || rotation.Has(noPromote, rotation.Retire) {
		t.Error("a kind acts only in the phases it lists, and rolls back only after a promote")
	}
}

func TestFingerprintTellsValuesApartWithoutRevealingThem(t *testing.T) {
	a, b := rotation.Fingerprint("correct horse"), rotation.Fingerprint("correct horsf")
	if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(a) {
		t.Fatalf("fingerprint %q is not 12 hex characters", a)
	}
	if a == b {
		t.Error("two values share a fingerprint")
	}
	if a != rotation.Fingerprint("correct horse") {
		t.Error("the same value fingerprints differently")
	}
}

// A kind takes every location from the declaration; a role it was not given is
// an error, never a guess.
func TestLocationRefusesARoleTheDeclarationDidNotName(t *testing.T) {
	d := rotation.Declaration{SecretID: "db", Locations: []rotation.Location{{Role: "url", Namespace: "shop", Secret: "postgres-url"}}}
	if l, err := d.Location("url"); err != nil || l.Secret != "postgres-url" {
		t.Fatalf("Location(url) = %+v, %v", l, err)
	}
	if _, err := d.Location("admin"); err == nil {
		t.Error("an undeclared role was returned")
	}
}

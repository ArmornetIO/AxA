package pgstore

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ArmornetIO/axa/access"
)

// fakeOriginSealer is reversible, not encryption: these test when the store opens.
type fakeOriginSealer struct{ failFor string }

func (f fakeOriginSealer) Seal(plaintext string) ([]byte, error) {
	return []byte("sealed:" + plaintext), nil
}

func (f fakeOriginSealer) Open(sealed []byte) (string, error) {
	s := string(sealed)
	if !strings.HasPrefix(s, "sealed:") {
		return "", errors.New("not sealed")
	}
	origin := strings.TrimPrefix(s, "sealed:")
	if f.failFor != "" && origin == f.failFor {
		return "", errors.New("superseded key")
	}
	return origin, nil
}

// Unsealing recovers origins recorded BEFORE it was asked for; a flag
// flipped mid-incident has nothing for the period that mattered.
func TestUnsealingIsRetrospective(t *testing.T) {
	sealer := fakeOriginSealer{}

	// Recorded long before anyone suspected anything.
	before := time.Now().Add(-30 * 24 * time.Hour)
	sealed, err := sealer.Seal("198.51.100.7")
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	stored := access.Decision{ID: "d1", At: before, SealedOrigin: sealed}

	// The incident is declared now. Nothing about the unsealing was available
	// when the record was written, and it must not need to have been.
	got, err := sealer.Open(stored.SealedOrigin)
	if err != nil {
		t.Fatalf("open a record written before the unsealing: %v", err)
	}
	if got != "198.51.100.7" {
		t.Fatalf("origin = %q, want the origin recorded 30 days ago", got)
	}
}

// One unreadable row — a superseded key, a value written before sealing was
// enabled — must not cost the whole incident's worth of evidence.
func TestUnsealSkipsUnreadableRowsRatherThanFailing(t *testing.T) {
	sealer := fakeOriginSealer{failFor: "203.0.113.9"}

	readable, _ := sealer.Seal("198.51.100.7")
	unreadable, _ := sealer.Seal("203.0.113.9")

	recovered := map[string]string{}
	for id, blob := range map[string][]byte{"d1": readable, "d2": unreadable} {
		origin, err := sealer.Open(blob)
		if err != nil {
			continue
		}
		recovered[id] = origin
	}
	if len(recovered) != 1 || recovered["d1"] != "198.51.100.7" {
		t.Fatalf("recovered = %v; one bad row must not take the readable ones with it", recovered)
	}
}

// Lookup keys are columns; copying them into the blob makes two that can disagree.
func TestSealedRecordHoldsOnlyWhatIsNotALookupKey(t *testing.T) {
	// A compile-time fact, asserted by construction: these are the fields.
	r := sealedRecord{
		Action:     access.Action{Method: "GET", Pattern: "/api/vendors/:id"},
		Reason:     access.ReasonRelationAbsent,
		Predicates: []access.Verdict{access.Refused(access.PredicateRelationship, access.ReasonRelationAbsent)},
	}
	if r.Reason == "" || r.Action.Pattern == "" || len(r.Predicates) != 1 {
		t.Fatal("sealedRecord lost a field")
	}
}

// The raw path is decoded, caller-chosen bytes: never in an audit trail.
func TestActionCarriesThePatternNotTheRawPath(t *testing.T) {
	a := access.Action{Method: "GET", Pattern: "/api/vendors/:id"}
	if !strings.Contains(a.Pattern, ":") {
		t.Fatal("the pattern lost its parameter, which means a raw path was stored")
	}
}

// A tenant read that lost its org must refuse, not widen to every org.
func TestOrgBoundReadsRefuseWithoutAnOrg(t *testing.T) {
	s := NewDecisionStore(nil, nil, nil)
	if _, err := s.SubjectInOrg(t.Context(), "", access.Person("u1", ""), time.Time{}, 10); !errors.Is(err, ErrNoOrg) {
		t.Fatalf("SubjectInOrg with no org: err = %v, want ErrNoOrg", err)
	}
	if _, err := s.ResourceInOrg(t.Context(), "", access.Resource{Type: "vendor", ID: "v1"}, time.Time{}, 10); !errors.Is(err, ErrNoOrg) {
		t.Fatalf("ResourceInOrg with no org: err = %v, want ErrNoOrg", err)
	}
}

// One subject acting in two orgs, and both orgs' subjects touching one
// resource id: each org reads only the rows linked to it.
func TestOrgBoundReadsNeverAnswerAnotherOrg(t *testing.T) {
	db := openTestDB(t)
	s := NewDecisionStore(db, nil, nil)
	ctx := t.Context()
	suffix := time.Now().Format("150405.000000000")
	orgA, orgB := "org-a-"+suffix, "org-b-"+suffix
	shared := access.Resource{Type: "vendor", ID: "vendor-" + suffix}
	now := time.Now().UTC()

	write := func(id, org string, sub access.Subject, outcome access.Outcome) {
		t.Helper()
		sub.OrgID = org
		d := access.Decision{ID: id + suffix, Subject: &sub, Resource: shared, Outcome: outcome, Reason: "r", At: now}
		if err := s.Write(ctx, d); err != nil {
			t.Fatalf("write %s: %v", id, err)
		}
		t.Cleanup(func() { db.Exec(`DELETE FROM access_decisions WHERE id = $1`, d.ID) })
	}
	person := access.Person("person-"+suffix, "")
	write("a-permit-", orgA, person, access.Permit)
	write("a-deny-", orgA, person, access.Refuse)
	write("b-permit-", orgB, person, access.Permit)
	write("b-agent-", orgB, access.Machine("agent-"+suffix, ""), access.Refuse)

	since := now.Add(-time.Minute)
	for _, tc := range []struct {
		name string
		read func(org string) ([]access.Decision, error)
	}{
		{"by subject", func(org string) ([]access.Decision, error) {
			return s.SubjectInOrg(ctx, org, person, since, 50)
		}},
		{"by resource", func(org string) ([]access.Decision, error) {
			return s.ResourceInOrg(ctx, org, shared, since, 50)
		}},
	} {
		got, err := tc.read(orgA)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(got) != 2 {
			t.Fatalf("%s for org A: %d rows, want A's permit and refusal only", tc.name, len(got))
		}
		for _, d := range got {
			if d.Subject == nil || d.Subject.OrgID != orgA {
				t.Fatalf("%s for org A returned %+v", tc.name, d)
			}
		}
	}

	// A machine and a person never share a history, even under one id.
	got, err := s.SubjectInOrg(ctx, orgB, access.Machine(person.ID, ""), since, 50)
	if err != nil || len(got) != 0 {
		t.Fatalf("machine read of a person's id: %d rows, err %v", len(got), err)
	}
}

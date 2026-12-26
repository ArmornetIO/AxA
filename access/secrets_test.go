package access_test

import (
	"context"
	"errors"
	"testing"

	"github.com/ArmornetIO/axa/access"
	"github.com/ArmornetIO/axa/secrets"
)

type countingSink struct{ got []access.Decision }

func (s *countingSink) Emit(d access.Decision) { s.got = append(s.got, d) }
func (*countingSink) Dropped() uint64          { return 0 }

type fixedGraph struct{ err error }

func (g fixedGraph) Check(context.Context, access.Subject, string, string, string) error {
	return g.err
}

func TestSecretPolicy(t *testing.T) {
	machine := func(c secrets.Caller) access.Subject { return access.Machine(c.Subject, c.Org) }
	for name, tc := range map[string]struct {
		graph   error
		subject func(secrets.Caller) access.Subject
		want    error
		reason  string
	}{
		"permit":          {nil, machine, nil, access.ReasonOK},
		"relation absent": {access.ErrRelationAbsent, machine, secrets.ErrRefused, access.ReasonRelationAbsent},
		"graph down":      {errors.New("dial tcp: refused"), machine, secrets.ErrUnavailable, access.ReasonGraphUnavailable},
		"zero subject": {nil, func(secrets.Caller) access.Subject { return access.Subject{} },
			secrets.ErrRefused, access.ReasonSubjectNotRepresentable},
	} {
		t.Run(name, func(t *testing.T) {
			sink := &countingSink{}
			g, err := access.SecretPolicy(access.SecretPolicyConfig{
				Service:    access.NewService(access.ServiceConfig{Graph: fixedGraph{tc.graph}, Sink: sink}),
				ObjectType: "secret",
				Relation:   "reader",
				Subject:    tc.subject,
			})
			if err != nil {
				t.Fatal(err)
			}
			got := g.Allowed(context.Background(), secrets.Caller{Kind: secrets.Agent, Subject: "a1", Org: "o1"}, "r1/abc")
			if got != tc.want {
				t.Fatalf("Allowed = %v, want exactly %v", got, tc.want)
			}
			if len(sink.got) != 1 {
				t.Fatalf("decisions recorded = %d, want 1", len(sink.got))
			}
			d := sink.got[0]
			if d.Reason != tc.reason || d.Resource != (access.Resource{Type: "secret", ID: "r1/abc"}) {
				t.Errorf("decision = %s %+v, want reason %s on secret:r1/abc", d.Reason, d.Resource, tc.reason)
			}
			// The credential ceiling always runs and has nothing to refuse here;
			// consent and the commercial axis are undeclared, so absent.
			if n := len(d.Predicates); n != 2 || d.Predicates[n-1].Predicate != access.PredicateRelationship {
				t.Errorf("predicates = %+v, want identity then relationship", d.Predicates)
			}
		})
	}
}

func TestSecretPolicyNeedsEveryField(t *testing.T) {
	if _, err := access.SecretPolicy(access.SecretPolicyConfig{ObjectType: "secret", Relation: "reader"}); err == nil {
		t.Fatal("accepted a config with no service or subject mapping")
	}
}

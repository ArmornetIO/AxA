package access

import (
	"context"
	"testing"
	"time"
)

type admitFunc func(Admission) string

func (f admitFunc) Admit(_ context.Context, a Admission) string { return f(a) }

func TestDecide(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	member := admitFunc(func(a Admission) string {
		if a.Subject != "alice" {
			return ReasonNotMember
		}
		if a.App == "billing" {
			return ReasonNotInPolicy
		}
		return ""
	})
	cases := []struct {
		name string
		h    Admitter
		a    Admission
		want string
	}{
		{"member", member, Admission{Subject: "alice", Org: "o1", App: "wiki"}, ReasonOK},
		{"not a member", member, Admission{Subject: "bob", Org: "o1", App: "wiki"}, ReasonNotMember},
		{"outside policy", member, Admission{Subject: "alice", Org: "o1", App: "billing"}, ReasonNotInPolicy},
		{"no subject", member, Admission{Org: "o1", App: "wiki"}, ReasonInvalidToken},
		// An org the host could not resolve is a wiring gap, never an admit.
		{"no org", member, Admission{Subject: "alice", App: "wiki"}, ReasonDisabled},
		{"no admitter", nil, Admission{Subject: "alice", Org: "o1", App: "wiki"}, ReasonDisabled},
		{"outage", admitFunc(func(Admission) string { return ReasonGraphUnavailable }), Admission{Subject: "alice", Org: "o1", App: "wiki"}, ReasonGraphUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := Decide(context.Background(), c.h, c.a, now)
			if d.Reason != c.want {
				t.Fatalf("reason %q, want %q", d.Reason, c.want)
			}
			if d.Allowed != (c.want == ReasonOK) {
				t.Fatalf("allowed %v for %q", d.Allowed, d.Reason)
			}
			if d.Audience != c.a.App {
				t.Fatalf("audience %q, want the app %q", d.Audience, c.a.App)
			}
		})
	}
}

func TestAppRefusalsAre403(t *testing.T) {
	for _, r := range []string{ReasonNotMember, ReasonNotInPolicy, ReasonUnknownApp} {
		if got := statusFor(r); got != 403 {
			t.Errorf("%s: status %d, want 403", r, got)
		}
	}
}

package web

import (
	"slices"
	"testing"

	"github.com/ArmornetIO/axa/authn"
)

func memberOf(orgs ...string) authn.OrgScope {
	s := authn.OrgScope{UserID: "u1", Provisioned: true}
	for _, o := range orgs {
		s.Memberships = append(s.Memberships, authn.OrgMembership{OrgID: o, Role: authn.RoleMember})
	}
	return s
}

func TestSeatCallerFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cred  Credential
		scope authn.OrgScope
		want  string
	}{
		{"a session with no org is not seated in its sole membership", Credential{OrgExplicit: true}, memberOf("org-owned"), ""},
		{"a token with no org concept uses its sole membership", Credential{}, memberOf("org-owned"), "org-owned"},
		{"a named org the caller is not in resolves to nothing", Credential{Org: "org-not-mine", OrgExplicit: true}, memberOf("org-owned"), ""},
		{"a named org backed by membership is honoured", Credential{Org: "org-owned", OrgExplicit: true}, memberOf("org-owned", "org-second"), "org-owned"},
		{"no named org and several memberships is not a guess", Credential{}, memberOf("org-a", "org-b"), ""},
		{"no memberships at all", Credential{}, memberOf(), ""},
		{"a named org with no memberships resolves to nothing", Credential{Org: "org-a", OrgExplicit: true}, memberOf(), ""},
		{"a person with no user row has no org, whatever the credential names", Credential{Org: "org-a"}, authn.OrgScope{}, ""},
		{"an agent acts in the org its token names", Credential{Subject: "agent:org-a:x", Org: "org-a", Agent: true}, authn.OrgScope{}, "org-a"},
		{"an agent whose token names no org has none", Credential{Subject: "agent::x", Agent: true}, authn.OrgScope{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := SeatCaller(tc.cred, tc.scope, nil)
			if got.ActiveOrg != tc.want {
				t.Errorf("active org %q, want %q", got.ActiveOrg, tc.want)
			}
			if got.ActiveOrg != "" && !slices.Contains(got.OrgIDs, got.ActiveOrg) {
				t.Errorf("active org %q is outside the caller's orgs %v", got.ActiveOrg, got.OrgIDs)
			}
		})
	}
}

// The operator hook seats host staff in the org their credential names, and
// nowhere else.
func TestSeatCallerOperator(t *testing.T) {
	staff := func(sub string) bool { return sub == "staff" }
	if got := SeatCaller(Credential{Subject: "staff", Org: "org-a", OrgExplicit: true}, memberOf(), staff); got.ActiveOrg != "org-a" || !slices.Contains(got.OrgIDs, "org-a") {
		t.Errorf("an operator in the org it signed into: %+v", got)
	}
	if got := SeatCaller(Credential{Subject: "staff", OrgExplicit: true}, memberOf(), staff); got.ActiveOrg != "" || len(got.OrgIDs) != 0 {
		t.Errorf("an operator naming no org was seated: %+v", got)
	}
	if got := SeatCaller(Credential{Subject: "someone", Org: "org-a", OrgExplicit: true}, memberOf("org-b"), staff); got.ActiveOrg != "" {
		t.Errorf("a non-operator was seated by the hook: %+v", got)
	}
	// With no user row the hook does not apply: there is nobody to seat.
	if got := SeatCaller(Credential{Subject: "staff", Org: "org-a"}, authn.OrgScope{}, staff); got.ActiveOrg != "" {
		t.Errorf("an unprovisioned operator was seated: %+v", got)
	}
}

package web

import (
	"slices"

	"github.com/ArmornetIO/axa/authn"
)

// Credential is what a verified credential says about the org its bearer
// acts in, before membership is consulted.
type Credential struct {
	Subject string
	// Org is the org the credential names; empty when it names none.
	Org string
	// OrgExplicit marks a credential whose empty Org is a decision (a session
	// that has not picked an org), as opposed to one with no org concept (a
	// personal access token).
	OrgExplicit bool
	// Agent marks an agent client's token. Its Org is a signed part of its
	// subject and is its whole scope: an agent has no user row.
	Agent bool
}

// Seat is who a request acts as, and in which org.
type Seat struct {
	// UserID is the internal user id; the subject when there is no user row.
	UserID string
	// OrgIDs is every org the caller may read across. Empty matches nothing.
	OrgIDs []string
	// ActiveOrg is the one org the caller acts in; empty when none is
	// unambiguous, and an org-scoped route must then refuse.
	ActiveOrg string
}

// SeatCaller decides the org a caller acts in. It fails closed:
//
//   - an org the credential names counts only if the caller is a member, so a
//     session cannot act in an org its user was removed from;
//   - a credential with no org concept uses the sole membership when there is
//     exactly one, and never a session's: that would seat a person in an org
//     they did not pick;
//   - an agent acts in the org its token names;
//   - anything else has no active org.
//
// operator, when it reports true for the subject, lets the host's own staff
// act in the org their credential names without a membership row. It never
// applies to an org the credential does not name.
func SeatCaller(cred Credential, scope authn.OrgScope, operator func(subject string) bool) Seat {
	if !scope.Provisioned {
		if cred.Agent && cred.Org != "" {
			return Seat{UserID: cred.Subject, OrgIDs: []string{cred.Org}, ActiveOrg: cred.Org}
		}
		return Seat{UserID: cred.Subject, OrgIDs: []string{}}
	}
	seat := Seat{UserID: scope.UserID, OrgIDs: make([]string, 0, len(scope.Memberships))}
	for _, m := range scope.Memberships {
		seat.OrgIDs = append(seat.OrgIDs, m.OrgID)
	}
	switch {
	case cred.Org != "" && slices.Contains(seat.OrgIDs, cred.Org):
		seat.ActiveOrg = cred.Org
	case cred.Org != "" && operator != nil && operator(cred.Subject):
		seat.ActiveOrg = cred.Org
		seat.OrgIDs = append(seat.OrgIDs, cred.Org)
	case cred.Org == "" && !cred.OrgExplicit && len(seat.OrgIDs) == 1:
		seat.ActiveOrg = seat.OrgIDs[0]
	}
	return seat
}

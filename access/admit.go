package access

import (
	"context"
	"slices"
	"time"
)

// Reasons an app admission is refused. Closed, like every reason here.
const (
	// ReasonNotMember means the person is not in the org that publishes the app.
	ReasonNotMember = "not_member"
	// ReasonNotInPolicy means the person is in the org but the app's policy
	// names neither them nor any group they belong to.
	ReasonNotInPolicy = "not_in_policy"
	// ReasonUnknownApp means no connector in the org publishes that app name.
	ReasonUnknownApp = "unknown_app"
)

// Admission is one person asking for one app. Org must come from the host's
// verified view of where the request arrived (the hostname it resolved, or the
// connector's own connection), never from anything the caller sent.
type Admission struct {
	Subject string
	Org     string
	App     string
	// Groups are the person's groups as their identity provider reported them
	// at sign-in. The host checks them; it never stores them.
	Groups []string
}

// Admitter is the host's half of an app decision: membership and policy live
// with the host, so the module holds only the shape of the question.
type Admitter interface {
	// Admit returns "" to admit, or one of the closed reason codes.
	Admit(ctx context.Context, a Admission) (reason string)
}

// Decide asks h and settles the answer into a Decision, so an app admission is
// audited in exactly the shape the god check's are.
func Decide(ctx context.Context, h Admitter, a Admission, now time.Time) Decision {
	out := Decision{Audience: a.App, At: now}
	if a.Subject == "" {
		return out.settle(ReasonInvalidToken)
	}
	out.Subject = &Subject{Kind: KindPerson, ID: a.Subject}
	if h == nil || a.Org == "" {
		return out.settle(ReasonDisabled)
	}
	if reason := h.Admit(ctx, a); reason != "" {
		return out.settle(reason)
	}
	return out.settle(ReasonOK)
}

// AppPolicy is who in the org may reach one app. The zero value names nobody
// and so admits every member: an app is open to its org until someone narrows
// it.
type AppPolicy struct {
	Everyone bool     `json:"everyone"`
	Users    []string `json:"users"`
	Groups   []string `json:"groups"`
}

// Admits reports whether a member with subject and groups is in the policy.
func (p AppPolicy) Admits(subject string, groups []string) bool {
	if p.Everyone || len(p.Users)+len(p.Groups) == 0 || slices.Contains(p.Users, subject) {
		return true
	}
	return slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(p.Groups, g) })
}

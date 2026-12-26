package access

import "context"

// Tiers is the host's: identity only asks.
type Tiers interface {
	// Includes takes the Subject because a MACHINE is never refused commercially
	// (it is deployed infra). reason: "", ReasonNotAdmitted or ReasonTierExcluded.
	Includes(ctx context.Context, s Subject, required string) (reason string, err error)
}

// Grants is the host's: whether the subject's org holds a named grant. Like
// Tiers, the host decides who is never refused (a machine is deployed infra).
type Grants interface {
	Holds(ctx context.Context, s Subject, grant string) (bool, error)
}

// Meter answers whether a metered capability is spent for the current period.
type Meter interface {
	// Exhausted reports whether the subject's organization has spent its
	// allowance of quota for the current period.
	Exhausted(ctx context.Context, s Subject, quota string) (bool, error)
}

// commercialEvaluator is tier, grant and quota: one question to the caller,
// three reasons in the record (upgrade, add on, wait).
type commercialEvaluator struct {
	tiers  Tiers
	meter  Meter
	grants Grants
}

// CommercialEvaluator: a nil source skips its part, so no metering never means
// refusing every metered route, and no grant source never means refusing every
// granted one.
func CommercialEvaluator(t Tiers, m Meter, g Grants) Evaluator {
	return commercialEvaluator{tiers: t, meter: m, grants: g}
}

func (commercialEvaluator) Predicate() Predicate { return PredicateCommercial }

func (commercialEvaluator) Declared(r Rule) bool {
	return r.Tier != "" || r.Quota != "" || r.Grant != ""
}

func (e commercialEvaluator) Evaluate(ctx context.Context, req Request) Verdict {
	// Fail OPEN, unlike consent: a blip locking out every paying customer costs
	// more than briefly admitting a waitlister. Legal exposure can't be risked.
	if req.Rule.Tier != "" && e.tiers != nil {
		if reason, err := e.tiers.Includes(ctx, req.Subject, req.Rule.Tier); err == nil && reason != "" {
			return Refused(PredicateCommercial, reason)
		}
	}
	if req.Rule.Grant != "" && e.grants != nil {
		if held, err := e.grants.Holds(ctx, req.Subject, req.Rule.Grant); err == nil && !held {
			return Refused(PredicateCommercial, ReasonGrantRequired)
		}
	}
	if req.Rule.Quota != "" && e.meter != nil {
		if spent, err := e.meter.Exhausted(ctx, req.Subject, req.Rule.Quota); err == nil && spent {
			return Refused(PredicateCommercial, ReasonQuotaExhausted)
		}
	}
	return Permitted(PredicateCommercial, ReasonOK)
}

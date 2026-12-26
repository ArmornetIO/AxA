package ginauthz

import (
	"fmt"
	"sort"

	"github.com/gin-gonic/gin"
)

// Registry is a deny-by-default Policy: an immutable (method, route pattern)
// → Rule table, built once at startup by a Builder. A route with no row is
// refused rather than served unprotected, and AssertComplete refuses to boot
// a router that mounted one.
type Registry struct {
	rules       map[string]Rule
	sessionOnly map[string]bool
}

func key(method, pattern string) string { return method + " " + pattern }

// Lookup implements Policy.
func (r *Registry) Lookup(method, pattern string) (Rule, bool) {
	rule, ok := r.rules[key(method, pattern)]
	return rule, ok
}

// Routes lists every declared route as "METHOD pattern", sorted, so a sweep
// over the whole API picks up a new route without a list of its own.
func (r *Registry) Routes() []string {
	return r.matching(func(string, Rule) bool { return true })
}

// RoutesWithTier lists the routes whose rule names tier, for asserting a
// slice of the product is what it is meant to be.
func (r *Registry) RoutesWithTier(tier string) []string {
	return r.matching(func(_ string, rule Rule) bool { return rule.Tier == tier })
}

// GodAdminRoutes lists every KindGodAdmin route, so a test can prove a
// deployment with god-admin off hides each without a list that drifts.
func (r *Registry) GodAdminRoutes() []string {
	return r.matching(func(_ string, rule Rule) bool { return rule.Kind == KindGodAdmin })
}

// UnscopedRoutes lists the routes a person's access token can never reach by
// oversight: no Scope and no SessionOnly. A route naming no scope refuses
// every token, so each must be a decision; a host asserts this is empty.
// Public, agent and god-admin routes take no person's token and are skipped.
func (r *Registry) UnscopedRoutes() []string {
	return r.matching(func(k string, rule Rule) bool {
		switch rule.Kind {
		case KindPublic, KindAgentIngest, KindGodAdmin:
			return false
		}
		return rule.Scope == "" && !r.sessionOnly[k]
	})
}

// Scopes lists every scope a route names, once each.
func (r *Registry) Scopes() []string {
	seen := map[string]bool{}
	var out []string
	for _, rule := range r.rules {
		if rule.Scope != "" && !seen[rule.Scope] {
			seen[rule.Scope] = true
			out = append(out, rule.Scope)
		}
	}
	sort.Strings(out)
	return out
}

func (r *Registry) matching(keep func(string, Rule) bool) []string {
	out := []string{}
	for k, rule := range r.rules {
		if keep(k, rule) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// AssertComplete reports every mounted route with no rule. A host calls it
// after mounting everything and refuses to boot on an error, so no route ships
// without an explicit authorization decision. Pass engine.Routes().
func AssertComplete(p Policy, routes gin.RoutesInfo) error {
	var missing []string
	for _, rt := range routes {
		if _, ok := p.Lookup(rt.Method, rt.Path); !ok {
			missing = append(missing, rt.Method+" "+rt.Path)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("ginauthz: %d registered route(s) have no authorization policy: %v", len(missing), missing)
}

// Builder accumulates route rules. Not safe for concurrent use; build once.
type Builder struct {
	rules       map[string]Rule
	sessionOnly map[string]bool
	dupes       []string
	defaultTier string
}

// NewBuilder starts a table whose identity-bearing routes default to
// defaultTier until an option narrows them; "" means no tier. Make the
// default the whole product, so an unmarked route is outside any smaller
// slice rather than accidentally inside one.
func NewBuilder(defaultTier string) *Builder {
	return &Builder{rules: map[string]Rule{}, sessionOnly: map[string]bool{}, defaultTier: defaultTier}
}

type spec struct {
	rule        Rule
	sessionOnly bool
}

// Option adjusts a route's rule after its kind is set.
type Option func(*spec)

// Scope adds a credential ceiling. Session callers carry no scopes and pass it.
func Scope(s string) Option { return func(sp *spec) { sp.rule.Scope = s } }

// SessionOnly declares that no access token may call the route: it acts as
// the person themselves. A route with no Scope already refuses every token;
// this records that the refusal was chosen, for UnscopedRoutes.
func SessionOnly() Option { return func(sp *spec) { sp.sessionOnly = true } }

// NoConsent exempts a route from the consent requirement: enough for a
// blocked caller to read the documents, accept them, and leave. Every use is a
// hole in the gate and wants a reason beside it.
func NoConsent() Option { return func(sp *spec) { sp.rule.Consent = false } }

// Quota declares the metered capability the route spends.
func Quota(q string) Option { return func(sp *spec) { sp.rule.Quota = q } }

// Tier places the route in a slice of the product. It says nothing about who
// may call the route; that is still the rule's job.
func Tier(t string) Option { return func(sp *spec) { sp.rule.Tier = t } }

// Grant declares a route part of something an org must hold a grant for.
func Grant(g string) Option { return func(sp *spec) { sp.rule.Grant = g } }

func (b *Builder) add(method, pattern string, s spec) *Builder {
	k := key(method, pattern)
	if _, exists := b.rules[k]; exists {
		// A route declared twice is a wiring bug: two rules would silently fight.
		b.dupes = append(b.dupes, k)
	}
	b.rules[k] = s.rule
	if s.sessionOnly {
		b.sessionOnly[k] = true
	}
	return b
}

// apply defaults the route to the default tier and requires consent, then
// lets the options narrow it: both defaults are the safe direction.
func (b *Builder) apply(r Rule, opts []Option) spec {
	r.Tier = b.defaultTier
	r.Consent = true
	s := spec{rule: r}
	for _, o := range opts {
		o(&s)
	}
	return s
}

// Public declares a route reachable with no identity. Any handler-level secret
// (an invite token, a webhook signature) is the handler's to check.
func (b *Builder) Public(method, pattern string) *Builder {
	return b.add(method, pattern, spec{rule: Rule{Kind: KindPublic}})
}

// Authenticated declares a route requiring valid claims but no role.
func (b *Builder) Authenticated(method, pattern string, opts ...Option) *Builder {
	return b.add(method, pattern, b.apply(Rule{Kind: KindAuthenticated}, opts))
}

// OrgRole declares a route requiring relation on an organization. idSpec is
// "@org_id" (the caller's own org) or ":org_id" (a named org from the route).
func (b *Builder) OrgRole(method, pattern, relation, idSpec string, opts ...Option) *Builder {
	return b.add(method, pattern, b.apply(Rule{
		Kind: KindOrgRole, ObjectType: "organization", ObjectIDSpec: idSpec, Relation: relation,
	}, opts))
}

// Object declares a route requiring relation on objectType:<resolved idSpec>,
// typically a ":param" naming the route's id.
func (b *Builder) Object(method, pattern, objectType, idSpec, relation string, opts ...Option) *Builder {
	return b.add(method, pattern, b.apply(Rule{
		Kind: KindObject, ObjectType: objectType, ObjectIDSpec: idSpec, Relation: relation,
	}, opts))
}

// GodAdmin declares an operator-only route.
func (b *Builder) GodAdmin(method, pattern string) *Builder {
	return b.add(method, pattern, spec{rule: Rule{Kind: KindGodAdmin}})
}

// AgentIngest declares a route authenticated by agent claims (org from token).
func (b *Builder) AgentIngest(method, pattern string) *Builder {
	return b.add(method, pattern, spec{rule: Rule{Kind: KindAgentIngest}})
}

// Self declares an authenticated route whose resource is keyed to the caller
// and enforced by the handler's own caller-scoped query.
func (b *Builder) Self(method, pattern string, opts ...Option) *Builder {
	return b.add(method, pattern, b.apply(Rule{Kind: KindSelf}, opts))
}

// Build returns the Registry and any route declared twice; treat a non-empty
// dupes as a fatal wiring error.
func (b *Builder) Build() (*Registry, []string) {
	return &Registry{rules: b.rules, sessionOnly: b.sessionOnly}, b.dupes
}

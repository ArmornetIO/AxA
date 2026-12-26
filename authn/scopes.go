package authn

import (
	"slices"
	"strings"
)

// Org roles used for PAT scope entitlement. These mirror the org role chain
// (owner ⇒ admin ⇒ member); god_admin is the platform superuser.
const (
	RoleOwner    = "owner"
	RoleAdmin    = "admin"
	RoleMember   = "member"
	RoleGodAdmin = "god_admin"
)

// ScopeCatalog is the scopes a host's personal access tokens may carry. The
// host declares it, because scopes name the host's features; this package
// only applies the rule for who may grant which.
type ScopeCatalog []string

// Known reports whether s is in the catalog.
func (c ScopeCatalog) Known(s string) bool { return slices.Contains(c, s) }

// Grantable returns the scopes a caller holding role may give a token. A
// token's authority never exceeds its issuer's:
//
//   - owner / admin / god_admin: every scope.
//   - member: read-only scopes (suffix ":read").
//   - any other role: nothing.
func (c ScopeCatalog) Grantable(role string) []string {
	switch role {
	case RoleOwner, RoleAdmin, RoleGodAdmin:
		return slices.Clone([]string(c))
	case RoleMember:
		var out []string
		for _, s := range c {
			if strings.HasSuffix(s, ":read") {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// CanGrant reports whether a caller with role may grant scope.
func (c ScopeCatalog) CanGrant(role, scope string) bool {
	return slices.Contains(c.Grantable(role), scope)
}

// Disallowed returns the requested scopes a caller with role may not grant,
// because the scope exceeds the role or is not in the catalog.
func (c ScopeCatalog) Disallowed(role string, requested []string) []string {
	var bad []string
	for _, s := range requested {
		if !c.CanGrant(role, s) {
			bad = append(bad, s)
		}
	}
	return bad
}

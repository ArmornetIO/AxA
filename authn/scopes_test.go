package authn_test

import (
	"slices"
	"testing"

	"github.com/ArmornetIO/axa/authn"
)

var catalog = authn.ScopeCatalog{"things:read", "things:write", "dns:admin", "tokens:manage", "notes:read"}

func TestAdminRolesGrantEverything(t *testing.T) {
	for _, role := range []string{"owner", "admin", "god_admin"} {
		if got := catalog.Grantable(role); !slices.Equal(got, []string(catalog)) {
			t.Fatalf("role %q grants %v, want the whole catalog", role, got)
		}
	}
	// A caller cannot change the host's catalog through what it was handed.
	catalog.Grantable("owner")[0] = "changed"
	if catalog[0] != "things:read" {
		t.Fatal("Grantable returned the catalog's own backing array")
	}
}

func TestMemberGrantsReadOnly(t *testing.T) {
	if got := catalog.Grantable("member"); !slices.Equal(got, []string{"things:read", "notes:read"}) {
		t.Fatalf("member grants %v", got)
	}
	for _, s := range []string{"things:write", "dns:admin", "tokens:manage"} {
		if catalog.CanGrant("member", s) {
			t.Errorf("member must not grant %q", s)
		}
	}
}

func TestUnknownRoleGrantsNothing(t *testing.T) {
	for _, role := range []string{"", "visitor"} {
		if got := catalog.Grantable(role); got != nil {
			t.Fatalf("role %q grants %v", role, got)
		}
	}
	if (authn.ScopeCatalog{}).CanGrant("owner", "things:read") {
		t.Fatal("an empty catalog granted a scope")
	}
}

func TestDisallowed(t *testing.T) {
	if bad := catalog.Disallowed("member", []string{"things:read", "dns:admin", "tokens:manage"}); !slices.Equal(bad, []string{"dns:admin", "tokens:manage"}) {
		t.Fatalf("member: %v", bad)
	}
	if bad := catalog.Disallowed("admin", []string{"things:read", "dns:admin"}); len(bad) != 0 {
		t.Fatalf("admin: %v", bad)
	}
	if bad := catalog.Disallowed("owner", []string{"made:up"}); !slices.Equal(bad, []string{"made:up"}) || catalog.Known("made:up") {
		t.Fatalf("unknown scope: %v", bad)
	}
}

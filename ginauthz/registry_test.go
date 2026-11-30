package ginauthz_test

import (
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/ArmornetIO/axa/ginauthz"
)

func TestLookup_HitAndDenyByDefault(t *testing.T) {
	reg, dupes := ginauthz.NewBuilder("full").
		Public("GET", "/healthz").
		Object("PATCH", "/api/vendors/:id", "vendor", ":id", "editor", ginauthz.Scope("vendors:write")).
		Build()
	if len(dupes) != 0 {
		t.Fatalf("unexpected dupes: %v", dupes)
	}

	// Declared route resolves to its rule.
	rule, ok := reg.Lookup("PATCH", "/api/vendors/:id")
	if !ok {
		t.Fatal("expected declared route to be found")
	}
	if rule.Kind != ginauthz.KindObject || rule.ObjectType != "vendor" ||
		rule.ObjectIDSpec != ":id" || rule.Relation != "editor" || rule.Scope != "vendors:write" {
		t.Fatalf("rule mismatch: %+v", rule)
	}

	// Public rule carries the public kind.
	if r, ok := reg.Lookup("GET", "/healthz"); !ok || r.Kind != ginauthz.KindPublic {
		t.Fatalf("public lookup = %+v ok=%v", r, ok)
	}

	// Undeclared route is a miss — deny-by-default.
	if _, ok := reg.Lookup("DELETE", "/api/vendors/:id"); ok {
		t.Fatal("undeclared route must miss (deny-by-default)")
	}
}

func TestBuild_DetectsDuplicates(t *testing.T) {
	_, dupes := ginauthz.NewBuilder("full").
		Public("GET", "/x").
		GodAdmin("GET", "/x"). // same (method, pattern) declared twice
		Build()
	if len(dupes) != 1 || dupes[0] != "GET /x" {
		t.Fatalf("expected one dupe 'GET /x', got %v", dupes)
	}
}

func TestAssertComplete(t *testing.T) {
	reg, _ := ginauthz.NewBuilder("full").
		Public("GET", "/healthz").
		OrgRole("GET", "/api/vendors", "viewer", "@org_id").
		Build()

	// A route set where one route has no policy.
	routes := gin.RoutesInfo{
		{Method: "GET", Path: "/healthz"},
		{Method: "GET", Path: "/api/vendors"},
		{Method: "POST", Path: "/api/vendors"}, // undeclared
	}
	err := ginauthz.AssertComplete(reg, routes)
	if err == nil {
		t.Fatal("expected AssertComplete to fail on an undeclared route")
	}
	if !strings.Contains(err.Error(), "POST /api/vendors") {
		t.Fatalf("error should name the missing route, got: %v", err)
	}

	// Fully-covered route set passes.
	covered := gin.RoutesInfo{
		{Method: "GET", Path: "/healthz"},
		{Method: "GET", Path: "/api/vendors"},
	}
	if err := ginauthz.AssertComplete(reg, covered); err != nil {
		t.Fatalf("expected complete coverage to pass, got: %v", err)
	}
}

// Identity-bearing routes start in the default tier and require consent; the
// options narrow them. A route naming no scope and not marked session-only is
// one a token can never reach by oversight, and is listed.
func TestDefaultsAndUnscoped(t *testing.T) {
	reg, _ := ginauthz.NewBuilder("full").
		Public("GET", "/healthz").
		Authenticated("GET", "/a").
		Authenticated("GET", "/b", ginauthz.Scope("b:read"), ginauthz.Tier("starter"), ginauthz.NoConsent()).
		Authenticated("POST", "/c", ginauthz.SessionOnly()).
		Build()
	a, _ := reg.Lookup("GET", "/a")
	b, _ := reg.Lookup("GET", "/b")
	if a.Tier != "full" || !a.Consent || b.Tier != "starter" || b.Consent {
		t.Fatalf("a = %+v, b = %+v", a, b)
	}
	if got := reg.UnscopedRoutes(); len(got) != 1 || got[0] != "GET /a" {
		t.Errorf("UnscopedRoutes = %v, want [GET /a]", got)
	}
	if got := reg.RoutesWithTier("starter"); len(got) != 1 || got[0] != "GET /b" {
		t.Errorf("RoutesWithTier(starter) = %v", got)
	}
}

package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/ArmornetIO/axa/access"
	"github.com/ArmornetIO/axa/authz"
	"github.com/ArmornetIO/axa/dex"
)

// The files a reader edits must grant what they say: an IdP identity signs in
// only as the agent bindings.yaml gives it, its groups reach the token
// prefixed, and each provider's mapping file turns its kind of group into the
// same relation.
func TestPolicyFiles(t *testing.T) {
	p, err := newIDP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ok := dex.WorkloadAttempt{
		ConnectorID: idpConnector, ClientID: "agent:demo-org:claude",
		Subject: "11111111-1111-4111-8111-111111111111", Audience: []string{idpAudience},
		Expiry: time.Now().Add(time.Minute), Groups: []string{"q3-readers"},
	}
	if _, err := p.admit(context.Background(), ok); err != nil {
		t.Errorf("bound workload refused: %v", err)
	}
	for name, edit := range map[string]func(*dex.WorkloadAttempt){
		"another agent's client": func(a *dex.WorkloadAttempt) { a.ClientID = "agent:demo-org:copilot" },
		"another org":            func(a *dex.WorkloadAttempt) { a.ClientID = "agent:other-org:claude" },
		"another audience":       func(a *dex.WorkloadAttempt) { a.Audience = []string{"someone-else"} },
		"another connector":      func(a *dex.WorkloadAttempt) { a.ConnectorID = "other" },
		"an unbound identity":    func(a *dex.WorkloadAttempt) { a.Subject = "nobody" },
	} {
		a := ok
		edit(&a)
		if _, err := p.admit(context.Background(), a); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}

	carried, err := p.carry(context.Background(), ok)
	if err != nil {
		t.Fatal(err)
	}
	want := authz.ContextualTuple{User: "agent:claude", Relation: "viewer", Object: "report:q3"}
	for file, groups := range map[string][]string{
		"mappings.yaml":             carried,
		"idps/auth0.mappings.yaml":  {"idp:read:q3"},
		"idps/google.mappings.yaml": {"idp:q3-readers@example.com"},
	} {
		mapper, err := authz.LoadMapper(file)
		if err != nil {
			t.Fatal(err)
		}
		if got := mapper.TuplesForGroups("agent:claude", groups); len(got) != 1 || got[0] != want {
			t.Errorf("%s: mapped %v, want [%v]", file, got, want)
		}
	}
	// Unprefixed, the IdP's own wording grants nothing.
	mapper, _ := authz.LoadMapper("mappings.yaml")
	if got := mapper.TuplesForGroups("agent:claude", ok.Groups); len(got) != 0 {
		t.Errorf("an unprefixed group mapped to %v", got)
	}

	routesFile, err := os.ReadFile("routes.yaml")
	if err != nil {
		t.Fatal(err)
	}
	routes, err := access.ParseExtAuthzRoutes(routesFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := access.ExtAuthz(nil, &access.Pipeline{}, routes); err != nil {
		t.Errorf("routes.yaml: %v", err)
	}
}

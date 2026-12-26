package pgstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/clients"
)

func (f *dirFixture) connector(org, typ string) string {
	var id string
	if err := f.db.QueryRow(`INSERT INTO connectors (id, type, name, resource_version, config, org_id) SELECT 'c-' || gen_random_uuid(), $2, 'idp', '1', '', $1 RETURNING id`, org, typ).Scan(&id); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { f.db.Exec(`DELETE FROM connectors WHERE id = $1`, id) })
	return id
}

func TestWorkloadBindingsAreBoundToTheOrg(t *testing.T) {
	f := newDirFixture(t)
	s, reg, ctx := NewWorkloadStore(f.db), NewClientRegistry(f.db), context.Background()
	user := f.person("admin", f.orgA, "admin")
	mine, theirs := authn.NewAgentClientID(f.orgA, "one"), authn.NewAgentClientID(f.orgB, "two")
	for id, org := range map[string]string{mine: f.orgA, theirs: f.orgB} {
		if err := reg.Record(ctx, id, org, ""); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { reg.Forget(ctx, id) })
	}
	connA, connB := f.connector(f.orgA, "oidc"), f.connector(f.orgB, "oidc")
	global, saml := f.connector("", "oidc"), f.connector(f.orgA, "saml")
	bind := func(org, client, conn, subject string) (clients.WorkloadBinding, error) {
		return s.CreateBinding(ctx, clients.WorkloadBinding{OrgID: org, ClientID: client, ConnectorID: conn, Subject: subject, Audience: "api", CreatedBy: user})
	}

	for name, tc := range map[string]struct{ client, conn string }{
		"another org's connector": {mine, connB},
		"a global connector":      {mine, global},
		"a non-OIDC connector":    {mine, saml},
		"an unknown connector":    {mine, "nope"},
		"another org's client":    {theirs, connA},
		"an unregistered client":  {authn.NewAgentClientID(f.orgA, "stray"), connA},
	} {
		if _, err := bind(f.orgA, tc.client, tc.conn, "svc-"+name); !errors.Is(err, clients.ErrConnectorNotOwned) {
			t.Errorf("%s: err = %v, want ErrConnectorNotOwned", name, err)
		}
	}

	b, err := bind(f.orgA, mine, connA, "svc")
	if err != nil || b.ID == "" || b.CreatedBy != user {
		t.Fatalf("own connector and client: %+v %v", b, err)
	}
	if _, err := bind(f.orgA, mine, connA, "svc"); !errors.Is(err, clients.ErrWorkloadBindingExists) {
		t.Errorf("same connector and subject twice: %v, want ErrWorkloadBindingExists", err)
	}
	if got, err := s.Binding(ctx, connA, "svc"); err != nil || got.ClientID != mine || got.OrgID != f.orgA {
		t.Errorf("Binding = %+v %v", got, err)
	}
	if _, err := s.Binding(ctx, connA, "other"); !errors.Is(err, clients.ErrWorkloadBindingNotFound) {
		t.Errorf("Binding unknown subject: %v", err)
	}
	if got, _ := s.ListBindings(ctx, f.orgB, mine); len(got) != 0 {
		t.Errorf("org B lists org A's binding: %v", got)
	}

	// Delete is bound to the org and to the client the route named.
	for name, del := range map[string][3]string{
		"another org":    {f.orgB, mine, b.ID},
		"another client": {f.orgA, theirs, b.ID},
		"not a uuid":     {f.orgA, mine, "1; DROP"},
	} {
		if err := s.DeleteBinding(ctx, del[0], del[1], del[2]); !errors.Is(err, clients.ErrWorkloadBindingNotFound) {
			t.Errorf("delete as %s: %v, want ErrWorkloadBindingNotFound", name, err)
		}
	}
	if got, _ := s.ListBindings(ctx, f.orgA, mine); len(got) != 1 {
		t.Fatalf("a refused delete removed the binding: %v", got)
	}

	// The marker and the cap are per org.
	if err := s.SetSecretSignIn(ctx, f.orgA, mine, user, false); err != nil {
		t.Fatal(err)
	}
	if on, _ := s.SecretSignIn(ctx, f.orgA, mine); on {
		t.Error("marker not set")
	}
	if on, _ := s.SecretSignIn(ctx, f.orgB, mine); !on {
		t.Error("org B reads org A's marker")
	}
	if err := s.SetSecretSignIn(ctx, f.orgB, mine, user, true); err != nil {
		t.Fatal(err)
	}
	if on, _ := s.SecretSignIn(ctx, f.orgA, mine); on {
		t.Error("org B cleared org A's marker")
	}
	if ttl, err := s.TokenTTL(ctx, f.orgA); err != nil || ttl != 0 {
		t.Errorf("no cap set: %v %v", ttl, err)
	}
	if err := s.SetTokenTTL(ctx, f.orgA, user, 90*time.Second); err != nil {
		t.Fatal(err)
	}
	if ttl, _ := s.TokenTTL(ctx, f.orgA); ttl != 90*time.Second {
		t.Errorf("cap = %v, want 90s", ttl)
	}
	if ttl, _ := s.TokenTTL(ctx, f.orgB); ttl != 0 {
		t.Errorf("org B reads org A's cap: %v", ttl)
	}
	if err := s.SetTokenTTL(ctx, f.orgA, user, 0); err == nil {
		t.Error("a zero cap was stored")
	}

	// Revoking the client takes its bindings and marker with it.
	if err := reg.Forget(ctx, mine); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Binding(ctx, connA, "svc"); !errors.Is(err, clients.ErrWorkloadBindingNotFound) {
		t.Errorf("binding outlived its client: %v", err)
	}
	if on, _ := s.SecretSignIn(ctx, f.orgA, mine); !on {
		t.Error("marker outlived its client")
	}
}

// A binding must not outlive its connector: ids are predictable, and the next
// connector under that id may be anyone's.
func TestDeletingAConnectorRemovesItsBindings(t *testing.T) {
	f := newDirFixture(t)
	s, reg, ctx := NewWorkloadStore(f.db), NewClientRegistry(f.db), context.Background()
	client := authn.NewAgentClientID(f.orgA, "one")
	if err := reg.Record(ctx, client, f.orgA, ""); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reg.Forget(ctx, client) })
	conn := f.connector(f.orgA, "oidc")
	if _, err := s.CreateBinding(ctx, clients.WorkloadBinding{OrgID: f.orgA, ClientID: client, ConnectorID: conn, Subject: "svc", Audience: "api"}); err != nil {
		t.Fatal(err)
	}
	orgs := NewOrgStore(f.db)
	if err := orgs.DeleteOrgConnector(ctx, f.orgB, conn); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Binding(ctx, conn, "svc"); err != nil {
		t.Fatalf("another org's delete removed the binding: %v", err)
	}
	// The broker deletes the connector row before the org store is told.
	f.exec(`DELETE FROM connectors WHERE id = $1`, conn)
	if err := orgs.DeleteOrgConnector(ctx, f.orgA, conn); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Binding(ctx, conn, "svc"); !errors.Is(err, clients.ErrWorkloadBindingNotFound) {
		t.Errorf("binding outlived its connector: %v", err)
	}
}

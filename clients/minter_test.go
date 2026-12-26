package clients_test

import (
	"context"
	"errors"
	. "github.com/ArmornetIO/axa/clients"
	"github.com/ArmornetIO/axa/clients/clientstest"
	"testing"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/authn"
)

// memClients is an axa.ClientStore with no org of its own, like the broker's.
type memClients struct {
	byID    map[string]axa.Client
	rotated map[string]int
}

func newMemClients() *memClients {
	return &memClients{byID: map[string]axa.Client{}, rotated: map[string]int{}}
}

func (m *memClients) Create(_ context.Context, c axa.Client) (string, error) {
	if _, ok := m.byID[c.ID]; ok {
		return "", axa.ErrClientExists
	}
	m.byID[c.ID] = c
	return "secret-0", nil
}
func (m *memClients) List(context.Context) ([]axa.Client, error) {
	out := []axa.Client{}
	for _, c := range m.byID {
		out = append(out, c)
	}
	return out, nil
}
func (m *memClients) Get(_ context.Context, id string) (axa.Client, error) {
	c, ok := m.byID[id]
	if !ok {
		return axa.Client{}, axa.ErrClientNotFound
	}
	return c, nil
}
func (m *memClients) Update(_ context.Context, c axa.Client) error {
	if _, ok := m.byID[c.ID]; !ok {
		return axa.ErrClientNotFound
	}
	m.byID[c.ID] = c
	return nil
}
func (m *memClients) Delete(_ context.Context, id string) error {
	if _, ok := m.byID[id]; !ok {
		return axa.ErrClientNotFound
	}
	delete(m.byID, id)
	return nil
}
func (m *memClients) RotateSecret(_ context.Context, id string) (string, error) {
	if _, ok := m.byID[id]; !ok {
		return "", axa.ErrClientNotFound
	}
	m.rotated[id]++
	return "secret-rotated", nil
}

type grants struct {
	fail             error
	created, deleted []string
}

func (g *grants) OnAgentClientCreated(_ context.Context, orgID, agentID string) error {
	if g.fail != nil {
		return g.fail
	}
	g.created = append(g.created, orgID+"/"+agentID)
	return nil
}
func (g *grants) OnAgentClientDeleted(_ context.Context, orgID, agentID string) {
	g.deleted = append(g.deleted, orgID+"/"+agentID)
}

// mustMint is the minted client's id; a mint that fails is a broken fixture.
func mustMint(c axa.Credentials, err error) string {
	if err != nil {
		panic(err)
	}
	return c.ClientID
}

func fixture() (Minter, *memClients, *clientstest.MemRegistry, *grants) {
	c, r, g := newMemClients(), clientstest.NewRegistry(), &grants{}
	return Minter{Clients: c, Registry: r, Grants: g, LogoURL: "https://host.example/logo.png"}, c, r, g
}

func TestMintRecordsOrgAndIssuer(t *testing.T) {
	m, c, r, g := fixture()
	ctx := context.Background()
	creds, err := m.MintBy(ctx, "org-a", "", "user-1")
	id, secret := creds.ClientID, creds.ClientSecret
	if err != nil || secret == "" || !authn.AgentOfOrg(id, "org-a") {
		t.Fatalf("mint: id %q secret %q err %v", id, secret, err)
	}
	if got := c.byID[id]; got.Name != id || got.Public || got.LogoURL != m.LogoURL {
		t.Errorf("stored client = %+v, want confidential, named by its id, with the host's logo", got)
	}
	if in, _ := r.InOrg(ctx, id, "org-a"); !in {
		t.Error("registry has no row for the new client")
	}
	if issuers, _ := r.Issuers(ctx, "org-a"); issuers[id] != "user-1" {
		t.Errorf("issuer = %q, want user-1", issuers[id])
	}
	if len(g.created) != 1 {
		t.Errorf("grants written = %v, want one", g.created)
	}
}

func TestFailedGrantLeavesNothing(t *testing.T) {
	m, c, r, g := fixture()
	g.fail = errors.New("graph down")
	if _, err := m.MintBy(context.Background(), "org-a", "x", "user-1"); err != ErrGrant {
		t.Fatalf("err = %v, want ErrGrant", err)
	}
	if len(c.byID) != 0 {
		t.Errorf("client left behind: %v", c.byID)
	}
	if issuers, _ := r.Issuers(context.Background(), "org-a"); len(issuers) != 0 {
		t.Errorf("registry row left behind: %v", issuers)
	}
}

// The broker reads and changes any client id handed to it, so every change
// must be refused before it gets there.
func TestChangesAreBoundToTheOrg(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(m Minter, org, id string) error{
		"revoke":  func(m Minter, org, id string) error { return m.RevokeIn(ctx, org, id) },
		"rotate":  func(m Minter, org, id string) error { _, err := m.Rotate(ctx, org, id, "u"); return err },
		"rename":  func(m Minter, org, id string) error { _, err := m.Rename(ctx, org, id, "n"); return err },
		"get":     func(m Minter, org, id string) error { _, err := m.Get(ctx, org, id); return err },
		"discard": func(m Minter, org, id string) error { return m.DiscardSecret(ctx, org, id) },
	} {
		t.Run(name, func(t *testing.T) {
			m, c, _, g := fixture()
			theirs := mustMint(m.MintBy(ctx, "org-b", "theirs", "u"))
			// A client the broker holds that no registry row vouches for, as one
			// minted around the Minter would be.
			unregistered := authn.NewAgentClientID("org-a", "stray")
			c.byID[unregistered] = axa.Client{ID: unregistered, Name: "stray"}
			c.byID["host-cli"] = axa.Client{ID: "host-cli", Name: "system", Public: true}
			before := len(c.byID)

			for label, id := range map[string]string{"another org's": theirs, "unregistered": unregistered, "system": "host-cli"} {
				if err := call(m, "org-a", id); !errors.Is(err, axa.ErrClientNotFound) {
					t.Errorf("%s client: err = %v, want ErrClientNotFound", label, err)
				}
			}
			if len(c.byID) != before || len(c.rotated) != 0 || len(g.deleted) != 0 || c.byID[theirs].Name != "theirs" {
				t.Errorf("a refused call reached the broker: clients %v rotated %v", c.byID, c.rotated)
			}
		})
	}
}

func TestRevokeRotateRenameOwnClient(t *testing.T) {
	m, c, r, g := fixture()
	ctx := context.Background()
	id := mustMint(m.MintBy(ctx, "org-a", "first", "user-1"))

	if secret, err := m.Rotate(ctx, "org-a", id, "user-2"); err != nil || secret == "" {
		t.Fatalf("rotate: %q %v", secret, err)
	}
	if issuers, _ := r.Issuers(ctx, "org-a"); issuers[id] != "user-2" {
		t.Errorf("issuer after rotate = %q, want user-2", issuers[id])
	}
	c.byID[id] = axa.Client{ID: id, Name: "first", RedirectURIs: []string{"https://x"}}
	if got, err := m.Rename(ctx, "org-a", id, "second"); err != nil || got.Name != "second" || c.byID[id].Public || len(c.byID[id].RedirectURIs) != 1 {
		t.Errorf("rename: %+v %v, stored %+v", got, err, c.byID[id])
	}
	if err := m.RevokeIn(ctx, "org-a", id); err != nil {
		t.Fatal(err)
	}
	if in, _ := r.InOrg(ctx, id, "org-a"); in || len(c.byID) != 0 || len(g.deleted) != 1 {
		t.Errorf("after revoke: registered %v clients %v grants removed %v", in, c.byID, g.deleted)
	}
}

func TestListIsTheOrgsRegisteredClients(t *testing.T) {
	m, c, _, _ := fixture()
	ctx := context.Background()
	mine := mustMint(m.MintBy(ctx, "org-a", "mine", "user-1"))
	mustMint(m.MintBy(ctx, "org-b", "theirs", "user-9"))
	stray := authn.NewAgentClientID("org-a", "stray")
	c.byID[stray] = axa.Client{ID: stray}
	got, err := m.List(ctx, "org-a")
	if err != nil || len(got) != 1 || got[0].ID != mine || got[0].IssuedBy != "user-1" {
		t.Errorf("list = %+v %v, want only %s", got, err, mine)
	}
}

func TestMintAsRefusesAnIDThatNamesNoOrg(t *testing.T) {
	m, c, _, _ := fixture()
	for _, pair := range [][2]string{{"", "x"}, {"org-a", ""}, {"org:a", "x"}, {"org-a", "x:y"}} {
		if _, err := m.MintAs(context.Background(), pair[0], pair[1], "n", ""); err != ErrAgentID {
			t.Errorf("MintAs(%q, %q): err = %v, want refusal", pair[0], pair[1], err)
		}
	}
	if len(c.byID) != 0 {
		t.Errorf("a refused mint created a client: %v", c.byID)
	}
}

// Revoke takes the org from the id, so it still cannot delete a client the
// registry does not place there.
func TestRevokeByIDStillNeedsARegistryRow(t *testing.T) {
	m, c, _, _ := fixture()
	ctx := context.Background()
	stray := authn.NewAgentClientID("org-a", "stray")
	c.byID[stray] = axa.Client{ID: stray}
	c.byID["host-cli"] = axa.Client{ID: "host-cli"}
	for _, id := range []string{stray, "host-cli"} {
		if err := m.Revoke(ctx, id); !errors.Is(err, axa.ErrClientNotFound) {
			t.Errorf("Revoke(%s) = %v, want ErrClientNotFound", id, err)
		}
	}
	id := mustMint(m.Mint(ctx, "org-a", "run"))
	if err := m.Revoke(ctx, id); err != nil || len(c.byID) != 2 {
		t.Errorf("Revoke of a minted client: %v, clients %v", err, c.byID)
	}
}

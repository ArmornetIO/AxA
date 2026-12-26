package web

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ArmornetIO/axa/clients/clientstest"
	"net/http"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/clients"
)

// brokerStub is a client store with no org of its own, like the broker's: it
// reads and changes whatever id it is handed.
type brokerStub struct {
	byID  map[string]axa.Client
	calls []string
}

func (b *brokerStub) Create(_ context.Context, c axa.Client) (string, error) {
	b.byID[c.ID] = c
	return "s3cret", nil
}
func (b *brokerStub) List(context.Context) ([]axa.Client, error) {
	out := []axa.Client{}
	for _, c := range b.byID {
		out = append(out, c)
	}
	return out, nil
}
func (b *brokerStub) Get(_ context.Context, id string) (axa.Client, error) {
	c, ok := b.byID[id]
	if !ok {
		return axa.Client{}, axa.ErrClientNotFound
	}
	return c, nil
}
func (b *brokerStub) Update(_ context.Context, c axa.Client) error {
	b.calls = append(b.calls, "update "+c.ID)
	b.byID[c.ID] = c
	return nil
}
func (b *brokerStub) Delete(_ context.Context, id string) error {
	b.calls = append(b.calls, "delete "+id)
	delete(b.byID, id)
	return nil
}
func (b *brokerStub) RotateSecret(_ context.Context, id string) (string, error) {
	b.calls = append(b.calls, "rotate "+id)
	return "n3w", nil
}

type grantStub struct{ fail error }

func (g grantStub) OnAgentClientCreated(context.Context, string, string) error { return g.fail }
func (grantStub) OnAgentClientDeleted(context.Context, string, string)         {}

type clientFixture struct {
	admin   *Admin
	broker  *brokerStub
	changes []string
}

func newClientFixture(grantErr error) *clientFixture {
	f := &clientFixture{broker: &brokerStub{byID: map[string]axa.Client{}}}
	f.admin = &Admin{
		Clients: &clients.Minter{Clients: f.broker, Registry: clientstest.NewRegistry(), Grants: grantStub{fail: grantErr}},
		OnClientChange: func(_ context.Context, org, id string, added bool) {
			f.changes = append(f.changes, org+" "+id)
		},
	}
	return f
}

// mint creates a client through the route and returns its id and agent id.
func (f *clientFixture) mint(t *testing.T, org string) (id, agentID string) {
	t.Helper()
	w := serve(f.admin, Caller{UserID: "u-" + org, OrgID: org, Role: authn.RoleAdmin}, http.MethodPost, "/api/admin/orgs/"+org+"/agent-clients", `{"name":"n"}`)
	var out AgentClientCreated
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusCreated || out.ClientSecret == "" {
		t.Fatalf("mint in %s: %d %s", org, w.Code, w.Body)
	}
	_, agentID, _ = authn.ParseAgentClientID(out.ClientID)
	return out.ClientID, agentID
}

var adminA = Caller{UserID: "u-a", OrgID: "org-a", Role: authn.RoleAdmin}

func TestClientRoutesOffWithoutAStore(t *testing.T) {
	if w := serve(&Admin{}, adminA, http.MethodGet, "/api/admin/orgs/org-a/agent-clients", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no client store: %d, want 503", w.Code)
	}
}

func TestClientRoutesBindThePathToTheCallersOrg(t *testing.T) {
	f := newClientFixture(nil)
	_, agentB := f.mint(t, "org-b")
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/agent-clients", `{}`},
		{http.MethodGet, "/agent-clients", ""},
		{http.MethodGet, "/agent-clients/" + agentB, ""},
		{http.MethodPatch, "/agent-clients/" + agentB, `{"name":"x"}`},
		{http.MethodDelete, "/agent-clients/" + agentB, ""},
		{http.MethodPost, "/agent-clients/" + agentB + "/rotate-secret", ""},
	} {
		if w := serve(f.admin, adminA, tc.method, "/api/admin/orgs/org-b"+tc.path, tc.body); w.Code != http.StatusForbidden {
			t.Errorf("%s org-b%s as org-a's admin: %d, want 403", tc.method, tc.path, w.Code)
		}
	}
	if len(f.broker.calls) != 0 || len(f.broker.byID) != 1 {
		t.Errorf("a refused request reached the broker: %v", f.broker.calls)
	}
}

func TestClientWritesNeedAnOrgAdmin(t *testing.T) {
	f := newClientFixture(nil)
	_, agent := f.mint(t, "org-a")
	writes := []struct{ method, path, body string }{
		{http.MethodPost, "/agent-clients", `{}`},
		{http.MethodPatch, "/agent-clients/" + agent, `{"name":"x"}`},
		{http.MethodDelete, "/agent-clients/" + agent, ""},
		{http.MethodPost, "/agent-clients/" + agent + "/rotate-secret", ""},
	}
	for _, role := range []string{authn.RoleMember, ""} {
		caller := Caller{UserID: "u", OrgID: "org-a", Role: role}
		for _, tc := range writes {
			if w := serve(f.admin, caller, tc.method, "/api/admin/orgs/org-a"+tc.path, tc.body); w.Code != http.StatusForbidden {
				t.Errorf("%s %s as role %q: %d, want 403", tc.method, tc.path, role, w.Code)
			}
		}
		if w := serve(f.admin, caller, http.MethodGet, "/api/admin/orgs/org-a/agent-clients", ""); w.Code != http.StatusOK {
			t.Errorf("list as role %q: %d, want 200 (reads are the host policy's to narrow)", role, w.Code)
		}
	}
	if len(f.broker.calls) != 0 || len(f.broker.byID) != 1 {
		t.Errorf("a refused write reached the broker: %v", f.broker.calls)
	}
	for _, c := range []Caller{{OrgID: "org-a", Role: authn.RoleOwner}, {OrgID: "org-a", Operator: true}} {
		if w := serve(f.admin, c, http.MethodPost, "/api/admin/orgs/org-a/agent-clients/"+agent+"/rotate-secret", ""); w.Code != http.StatusOK {
			t.Errorf("rotate as %+v: %d, want 200", c, w.Code)
		}
	}
}

// The path's agent id is only ever the last segment of the caller's own
// "agent:<org>:" id, so nothing a caller types reaches another org's client,
// an unregistered one, or the host's own.
func TestClientPathCannotReachAnotherClient(t *testing.T) {
	f := newClientFixture(nil)
	theirs, agentB := f.mint(t, "org-b")
	f.broker.byID["host-cli"] = axa.Client{ID: "host-cli", Public: true}
	stray := authn.NewAgentClientID("org-a", "stray")
	f.broker.byID[stray] = axa.Client{ID: stray}

	unknown := serve(f.admin, adminA, http.MethodGet, "/api/admin/orgs/org-a/agent-clients/does-not-exist", "")
	for _, agentID := range []string{agentB, "stray", "host-cli", theirs, "org-b:" + agentB} {
		for _, tc := range []struct{ method, suffix, body string }{
			{http.MethodGet, "", ""},
			{http.MethodPatch, "", `{"name":"x"}`},
			{http.MethodDelete, "", ""},
			{http.MethodPost, "/rotate-secret", ""},
		} {
			w := serve(f.admin, adminA, tc.method, "/api/admin/orgs/org-a/agent-clients/"+agentID+tc.suffix, tc.body)
			if w.Code != http.StatusNotFound || w.Body.String() != unknown.Body.String() {
				t.Errorf("%s %q: %d %s, want the same 404 as an unknown client", tc.method, agentID, w.Code, w.Body)
			}
		}
	}
	if len(f.broker.calls) != 0 {
		t.Errorf("a refused request reached the broker: %v", f.broker.calls)
	}
}

func TestClientListIsThisOrgOnly(t *testing.T) {
	f := newClientFixture(nil)
	mine, _ := f.mint(t, "org-a")
	f.mint(t, "org-b")
	w := serve(f.admin, Caller{OrgID: "org-a", Role: authn.RoleMember}, http.MethodGet, "/api/admin/orgs/org-a/agent-clients", "")
	var got struct{ Items, Agents []AgentClient }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Items) != 1 || got.Items[0].ClientID != mine || got.Items[0].IssuedBy != "u-org-a" || len(got.Agents) != 1 {
		t.Errorf("list = %s, want only %s under items and agents, issued by u-org-a", w.Body, mine)
	}
	if strings.Contains(w.Body.String(), "secret") {
		t.Errorf("list carries a secret: %s", w.Body)
	}
}

func TestFailedGrantCreatesNothing(t *testing.T) {
	f := newClientFixture(errors.New("graph down"))
	w := serve(f.admin, adminA, http.MethodPost, "/api/admin/orgs/org-a/agent-clients", `{}`)
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "graph down") {
		t.Errorf("failed grant: %d %s, want a 500 that does not carry the cause", w.Code, w.Body)
	}
	if len(f.broker.byID) != 0 || len(f.changes) != 0 {
		t.Errorf("failed grant left a client or told the host: %v %v", f.broker.byID, f.changes)
	}
}

func TestRenameKeepsTheClientConfidential(t *testing.T) {
	f := newClientFixture(nil)
	id, agent := f.mint(t, "org-a")
	w := serve(f.admin, adminA, http.MethodPatch, "/api/admin/orgs/org-a/agent-clients/"+agent, `{"name":"renamed","public":true,"redirect_uris":["https://evil"]}`)
	if got := f.broker.byID[id]; w.Code != http.StatusOK || got.Name != "renamed" || got.Public || len(got.RedirectURIs) != 0 {
		t.Errorf("rename: %d, stored %+v", w.Code, got)
	}
}

func TestClientLifecycleTellsTheHost(t *testing.T) {
	f := newClientFixture(nil)
	id, agent := f.mint(t, "org-a")
	if w := serve(f.admin, adminA, http.MethodPost, "/api/admin/orgs/org-a/agent-clients/"+agent+"/rotate-secret", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "n3w") {
		t.Fatalf("rotate: %d %s", w.Code, w.Body)
	}
	if w := serve(f.admin, adminA, http.MethodDelete, "/api/admin/orgs/org-a/agent-clients/"+agent, ""); w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if len(f.changes) != 3 || len(f.broker.byID) != 0 {
		t.Errorf("host told %v, broker holds %v; want three notices for %s and nothing left", f.changes, f.broker.byID, id)
	}
}

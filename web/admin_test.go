package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/authn"
)

type patStub struct{ authn.PATStore }

func (patStub) Create(_ context.Context, t authn.PATToken) (authn.PATToken, error) {
	t.ID = "pat_1"
	return t, nil
}

type inviteStub struct {
	authn.InviteStore
	created []authn.Invite
	byToken authn.Invite
}

func (s *inviteStub) ByToken(context.Context, string) (authn.Invite, error) { return s.byToken, nil }

func (s *inviteStub) Create(_ context.Context, inv authn.Invite, _ string) (authn.Invite, error) {
	s.created = append(s.created, inv)
	return inv, nil
}

func (s *inviteStub) ListByOrg(context.Context, string) ([]authn.Invite, error) {
	return s.created, nil
}

type orgStub struct {
	authn.OrgStore
	ids    map[string][]string
	global map[string]bool
}

func (o orgStub) ListConnectorIDs(_ context.Context, org string) ([]string, error) {
	return o.ids[org], nil
}
func (o orgStub) IsGlobalConnector(_ context.Context, id string) (bool, error) {
	return o.global[id], nil
}
func (orgStub) DeleteOrgConnector(context.Context, string, string) error { return nil }

type connStub struct {
	axa.ConnectorStore
	deleted []string
}

func (c *connStub) Delete(_ context.Context, id string) error {
	c.deleted = append(c.deleted, id)
	return nil
}

// serve mounts a's routes on a mux and calls one as caller.
func serve(a *Admin, caller Caller, method, path, body string) *httptest.ResponseRecorder {
	mux := http.NewServeMux()
	for _, rt := range a.Routes() {
		mux.Handle(rt.Method+" "+rt.Path, rt.Handler)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r = r.WithContext(WithCaller(r.Context(), caller))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func TestAdminUnconfiguredIs503(t *testing.T) {
	if w := serve(&Admin{}, Caller{UserID: "u"}, http.MethodGet, "/api/tokens", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no PAT store: %d, want 503", w.Code)
	}
}

// A PAT may never exceed whoever issues it: a member's role, or a token's own
// scopes.
func TestCreatePATIsAttenuated(t *testing.T) {
	a := &Admin{PATs: patStub{}, Scopes: authn.ScopeCatalog{"tokens:manage", "vendors:read", "dns:admin"}}
	member := Caller{UserID: "u", OrgID: "o", Role: authn.RoleMember}
	if w := serve(a, member, http.MethodPost, "/api/tokens", `{"name":"x","scopes":["dns:admin"]}`); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "dns:admin") {
		t.Errorf("member granting dns:admin: %d %s", w.Code, w.Body)
	}
	token := Caller{UserID: "u", OrgID: "o", Role: authn.RoleAdmin, Restricted: true, Scopes: []string{"tokens:manage", "vendors:read"}}
	if w := serve(a, token, http.MethodPost, "/api/tokens", `{"name":"x","scopes":["vendors:read"]}`); w.Code != http.StatusCreated {
		t.Errorf("token passing on a scope it holds: %d %s", w.Code, w.Body)
	}
	if w := serve(a, token, http.MethodPost, "/api/tokens", `{"name":"x","scopes":["dns:admin"]}`); w.Code != http.StatusForbidden {
		t.Errorf("token granting a scope it lacks: %d %s", w.Code, w.Body)
	}
	w := serve(a, token, http.MethodGet, "/api/tokens/scopes", "")
	var got struct{ Items, Scopes []string }
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if len(got.Items) != 2 || len(got.Scopes) != 2 {
		t.Errorf("token caller's grantable scopes = %s, want its own two under items and scopes", w.Body)
	}
}

// The policy authorized the caller in their own org; the path may not name
// another.
func TestOrgRoutesBindThePathToTheCallersOrg(t *testing.T) {
	inv := &inviteStub{}
	a := &Admin{Invites: inv}
	if w := serve(a, Caller{UserID: "u", OrgID: "org-a"}, http.MethodPost, "/api/admin/orgs/org-b/invites", `{"kind":"user","binding":"x@acme.com","role":"admin"}`); w.Code != http.StatusForbidden || len(inv.created) != 0 {
		t.Fatalf("other org's path: %d, created %v", w.Code, inv.created)
	}
	w := serve(a, Caller{UserID: "u", OrgID: "org-a"}, http.MethodPost, "/api/admin/orgs/org-a/invites", `{"kind":"domain","binding":"@Acme.COM","role":"member"}`)
	if w.Code != http.StatusCreated || inv.created[0].Binding != "acme.com" || inv.created[0].OrgID != "org-a" {
		t.Fatalf("own org: %d %s, created %+v", w.Code, w.Body, inv.created)
	}
	if w := serve(a, Caller{OrgID: "org-a"}, http.MethodPost, "/api/admin/orgs/org-a/invites", `{"kind":"domain","binding":"gmail.com","role":"member"}`); w.Code != http.StatusBadRequest {
		t.Errorf("mailbox-provider domain: %d", w.Code)
	}
}

// The broker is not org-scoped and connector ids are predictable, so delete
// checks the org has the connector, and only an operator removes a global.
func TestDeleteConnectorChecksOwnership(t *testing.T) {
	conns := &connStub{}
	a := &Admin{Connectors: conns, Orgs: orgStub{
		ids:    map[string][]string{"org-a": {"oidc-org-a", "github"}, "org-b": {"oidc-org-b"}},
		global: map[string]bool{"github": true},
	}}
	admin := Caller{UserID: "u", OrgID: "org-a"}
	for path, want := range map[string]int{
		"/api/admin/orgs/org-a/connectors/oidc-org-b": http.StatusNotFound,
		"/api/admin/orgs/org-a/connectors/github":     http.StatusForbidden,
	} {
		if w := serve(a, admin, http.MethodDelete, path, ""); w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
	}
	if len(conns.deleted) != 0 {
		t.Fatalf("refused deletes reached the broker: %v", conns.deleted)
	}
	if w := serve(a, admin, http.MethodDelete, "/api/admin/orgs/org-a/connectors/oidc-org-a", ""); w.Code != http.StatusNoContent {
		t.Errorf("own connector: %d", w.Code)
	}
	admin.Operator = true
	if w := serve(a, admin, http.MethodDelete, "/api/admin/orgs/org-a/connectors/github", ""); w.Code != http.StatusNoContent {
		t.Errorf("operator deleting a global: %d", w.Code)
	}
}

type scopeStub map[string][]authn.OrgMembership

func (s scopeStub) ResolveOrgScope(_ context.Context, subject string) (authn.OrgScope, error) {
	return authn.OrgScope{Memberships: s[subject]}, nil
}

// A token holder has no session to list orgs from, so it asks with its token.
func TestListMyOrgsForATokenCaller(t *testing.T) {
	a := &Admin{Users: scopeStub{"sub-1": {{OrgID: "org-a", Role: "admin"}, {OrgID: "org-b", Role: "member"}}}}
	w := serve(a, Caller{Subject: "sub-1", OrgID: "org-b"}, http.MethodGet, "/api/orgs", "")
	var got ListPage[MyOrg]
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || len(got.Items) != 2 || got.Items[0].Active || !got.Items[1].Active {
		t.Errorf("two memberships: %d %s", w.Code, w.Body)
	}
	if w := serve(a, Caller{Subject: "sub-2"}, http.MethodGet, "/api/orgs", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("no memberships: %d %s", w.Code, w.Body)
	}
	if w := serve(a, Caller{}, http.MethodGet, "/api/orgs", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("no subject: %d, want 401", w.Code)
	}
}

// An invite link may be forwarded, so its public preview never names who the
// invite was bound to.
func TestInvitePreviewLeavesTheBindingOut(t *testing.T) {
	h := &Handlers{Invites: &inviteStub{byToken: authn.Invite{
		ID: "i1", OrgID: "org-a", Kind: "user", Role: "member", Binding: "dana@acme.com", ExpiresAt: time.Now().Add(time.Hour),
	}}}
	r := httptest.NewRequest(http.MethodGet, "/api/invites/tok", nil)
	w := httptest.NewRecorder()
	h.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"valid":true`) {
		t.Fatalf("preview: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "acme.com") {
		t.Fatalf("preview names the binding: %s", w.Body)
	}
}

// A step-up proves an account for the org the caller acts in: a member may
// not start one, and the org comes from the caller, never the body.
func TestStepUpStartIsAdminOnlyAndBoundToTheCallersOrg(t *testing.T) {
	var gotOrg string
	a := &Admin{StepUp: func(_ http.ResponseWriter, _ *http.Request, orgID, _, _ string) (string, bool) {
		gotOrg = orgID
		return "https://issuer.example/auth", true
	}}
	call := func(c Caller) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/auth/step-up",
			strings.NewReader(`{"connector_id":"github","intent":"claim","org_id":"org-other"}`))
		w := httptest.NewRecorder()
		for _, rt := range a.Routes() {
			if rt.Path == "/api/auth/step-up" {
				rt.Handler.ServeHTTP(w, r.WithContext(WithCaller(r.Context(), c)))
			}
		}
		return w
	}
	if w := call(Caller{OrgID: "org-a", Role: authn.RoleMember}); w.Code != http.StatusForbidden || gotOrg != "" {
		t.Fatalf("a member started a step-up: %d, org %q", w.Code, gotOrg)
	}
	if w := call(Caller{OrgID: "org-a", Role: authn.RoleAdmin}); w.Code != http.StatusOK || gotOrg != "org-a" {
		t.Fatalf("admin: %d, org %q", w.Code, gotOrg)
	}
}

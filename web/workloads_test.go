package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/clients"
)

// workloadStub keeps bindings per client and refuses any connector it was not
// told the org owns, as the SQL store does.
type workloadStub struct {
	owned    map[string]string // connector → org
	bindings map[string][]clients.WorkloadBinding
	off      map[string]bool
	ttl      map[string]time.Duration
	fail     error
}

func newWorkloadStub() *workloadStub {
	return &workloadStub{owned: map[string]string{"oidc-a": "org-a", "oidc-b": "org-b"},
		bindings: map[string][]clients.WorkloadBinding{}, off: map[string]bool{}, ttl: map[string]time.Duration{}}
}

func (s *workloadStub) Binding(context.Context, string, string) (clients.WorkloadBinding, error) {
	return clients.WorkloadBinding{}, clients.ErrWorkloadBindingNotFound
}
func (s *workloadStub) TokenTTL(_ context.Context, org string) (time.Duration, error) {
	return s.ttl[org], s.fail
}
func (s *workloadStub) ListBindings(_ context.Context, org, client string) ([]clients.WorkloadBinding, error) {
	return s.bindings[org+" "+client], s.fail
}
func (s *workloadStub) CreateBinding(_ context.Context, b clients.WorkloadBinding) (clients.WorkloadBinding, error) {
	if s.owned[b.ConnectorID] != b.OrgID {
		return clients.WorkloadBinding{}, clients.ErrConnectorNotOwned
	}
	b.ID = "b1"
	s.bindings[b.OrgID+" "+b.ClientID] = append(s.bindings[b.OrgID+" "+b.ClientID], b)
	return b, nil
}
func (s *workloadStub) DeleteBinding(_ context.Context, org, client, id string) error {
	if len(s.bindings[org+" "+client]) == 0 || id != "b1" {
		return clients.ErrWorkloadBindingNotFound
	}
	delete(s.bindings, org+" "+client)
	return nil
}
func (s *workloadStub) SetSecretSignIn(_ context.Context, org, client, _ string, on bool) error {
	s.off[org+" "+client] = !on
	return nil
}
func (s *workloadStub) SecretSignIn(_ context.Context, org, client string) (bool, error) {
	return !s.off[org+" "+client], nil
}
func (s *workloadStub) SetTokenTTL(_ context.Context, org, _ string, ttl time.Duration) error {
	if ttl <= 0 {
		delete(s.ttl, org)
		return nil
	}
	s.ttl[org] = ttl
	return nil
}

func workloadFixture(t *testing.T) (*clientFixture, *workloadStub, string, string) {
	f, w := newClientFixture(nil), newWorkloadStub()
	f.admin.Workloads, f.admin.WorkloadTokenCap = w, time.Hour
	id, agent := f.mint(t, "org-a")
	return f, w, id, agent
}

const orgA = "/api/admin/orgs/org-a"

func TestWorkloadRoutesOffWithoutAStore(t *testing.T) {
	f := newClientFixture(nil)
	if w := serve(f.admin, adminA, http.MethodGet, orgA+"/agent-signin", ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no workload store: %d, want 503", w.Code)
	}
}

func TestWorkloadWritesAreBoundToOrgRoleAndClient(t *testing.T) {
	f, ws, _, agent := workloadFixture(t)
	_, agentB := f.mint(t, "org-b")
	body := `{"connector_id":"oidc-a","subject":"svc","audience":"api"}`
	one := orgA + "/agent-clients/" + agent

	for name, tc := range map[string]struct {
		caller             Caller
		method, path, body string
		want               int
	}{
		"another org's path":        {adminA, http.MethodPost, "/api/admin/orgs/org-b/agent-clients/" + agentB + "/workloads", body, http.StatusForbidden},
		"member binds":              {Caller{OrgID: "org-a", Role: authn.RoleMember}, http.MethodPost, one + "/workloads", body, http.StatusForbidden},
		"member discards secret":    {Caller{OrgID: "org-a", Role: authn.RoleMember}, http.MethodPut, one + "/secret-signin", `{"enabled":false}`, http.StatusForbidden},
		"member sets the cap":       {Caller{OrgID: "org-a", Role: authn.RoleMember}, http.MethodPut, orgA + "/agent-signin", `{"workload_token_ttl_seconds":60}`, http.StatusForbidden},
		"another org's client":      {adminA, http.MethodPost, orgA + "/agent-clients/" + agentB + "/workloads", body, http.StatusNotFound},
		"another org's connector":   {adminA, http.MethodPost, one + "/workloads", `{"connector_id":"oidc-b","subject":"svc","audience":"api"}`, http.StatusNotFound},
		"an unknown connector":      {adminA, http.MethodPost, one + "/workloads", `{"connector_id":"nope","subject":"svc","audience":"api"}`, http.StatusNotFound},
		"no subject":                {adminA, http.MethodPost, one + "/workloads", `{"connector_id":"oidc-a","audience":"api"}`, http.StatusBadRequest},
		"oversized audience":        {adminA, http.MethodPost, one + "/workloads", `{"connector_id":"oidc-a","subject":"s","audience":"` + strings.Repeat("a", 513) + `"}`, http.StatusBadRequest},
		"secret off, no binding":    {adminA, http.MethodPut, one + "/secret-signin", `{"enabled":false}`, http.StatusConflict},
		"secret on by this route":   {adminA, http.MethodPut, one + "/secret-signin", `{"enabled":true}`, http.StatusBadRequest},
		"cap above the host's":      {adminA, http.MethodPut, orgA + "/agent-signin", `{"workload_token_ttl_seconds":3601}`, http.StatusBadRequest},
		"cap of zero":               {adminA, http.MethodPut, orgA + "/agent-signin", `{"workload_token_ttl_seconds":0}`, http.StatusBadRequest},
		"cap field absent":          {adminA, http.MethodPut, orgA + "/agent-signin", `{}`, http.StatusBadRequest},
		"delete an unknown binding": {adminA, http.MethodDelete, one + "/workloads/zzz", "", http.StatusNotFound},
	} {
		if w := serve(f.admin, tc.caller, tc.method, tc.path, tc.body); w.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, tc.want)
		}
	}
	if len(ws.bindings) != 0 || len(ws.off) != 0 || len(ws.ttl) != 0 || len(f.broker.calls) != 0 {
		t.Errorf("a refused request changed state: %+v broker %v", ws, f.broker.calls)
	}
}

func TestWorkloadLifecycle(t *testing.T) {
	f, ws, id, agent := workloadFixture(t)
	one := orgA + "/agent-clients/" + agent
	if w := serve(f.admin, adminA, http.MethodPost, one+"/workloads", `{"connector_id":"oidc-a","subject":"svc","audience":"api"}`); w.Code != http.StatusCreated {
		t.Fatalf("bind: %d %s", w.Code, w.Body)
	}
	if got := ws.bindings["org-a "+id]; len(got) != 1 || got[0].CreatedBy != "u-a" {
		t.Fatalf("stored binding = %+v, want org and client from the route and the caller as author", got)
	}
	// Discarding the secret replaces it with one nobody sees, then marks it.
	if w := serve(f.admin, adminA, http.MethodPut, one+"/secret-signin", `{"enabled":false}`); w.Code != http.StatusNoContent || strings.Contains(w.Body.String(), "n3w") {
		t.Fatalf("secret off: %d %s", w.Code, w.Body)
	}
	var got Workloads
	w := serve(f.admin, Caller{OrgID: "org-a", Role: authn.RoleMember}, http.MethodGet, one+"/workloads", "")
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.SecretSignIn || len(got.Bindings) != 1 || len(f.broker.calls) != 1 {
		t.Errorf("list after secret off: %s, broker %v", w.Body, f.broker.calls)
	}
	// Rotating shows a new secret, so secret sign-in is on again.
	if w := serve(f.admin, adminA, http.MethodPost, one+"/rotate-secret", ""); w.Code != http.StatusOK || ws.off["org-a "+id] {
		t.Errorf("rotate: %d, marker still set: %v", w.Code, ws.off)
	}
	if w := serve(f.admin, adminA, http.MethodDelete, one+"/workloads/b1", ""); w.Code != http.StatusNoContent || len(ws.bindings) != 0 {
		t.Errorf("unbind: %d, left %v", w.Code, ws.bindings)
	}
}

func TestOrgMayOnlyLowerTheTokenCap(t *testing.T) {
	f, ws, _, _ := workloadFixture(t)
	var got AgentSignin
	w := serve(f.admin, adminA, http.MethodPut, orgA+"/agent-signin", `{"workload_token_ttl_seconds":300}`)
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.ServerCapSeconds != 3600 || got.TTLSeconds == nil || *got.TTLSeconds != 300 {
		t.Fatalf("set: %d %s", w.Code, w.Body)
	}
	w = serve(f.admin, adminA, http.MethodPut, orgA+"/agent-signin", `{"workload_token_ttl_seconds":null}`)
	if !strings.Contains(w.Body.String(), `"workload_token_ttl_seconds":null`) || len(ws.ttl) != 0 {
		t.Errorf("clear: %d %s", w.Code, w.Body)
	}
	ws.fail = errors.New("db: secret detail")
	if w := serve(f.admin, adminA, http.MethodGet, orgA+"/agent-signin", ""); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "secret detail") {
		t.Errorf("store error: %d %s, want a 500 without the cause", w.Code, w.Body)
	}
}

package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/ArmornetIO/axa/clients"
)

// Workload sign-in: an agent client that signs in with its org IdP's token
// instead of a secret.

// maxWorkloadField bounds subject and audience: a real IdP value is far
// shorter, and these are compared verbatim on every exchange.
const maxWorkloadField = 512

// CreateWorkloadRequest holds the only client-settable fields: the org and
// client come from the route, the id and author from the server.
type CreateWorkloadRequest struct {
	ConnectorID string `json:"connector_id"`
	Subject     string `json:"subject"`
	Audience    string `json:"audience"`
}

type WorkloadBinding struct {
	ID            string    `json:"id"`
	ConnectorID   string    `json:"connector_id"`
	ConnectorName string    `json:"connector_name"`
	Subject       string    `json:"subject"`
	Audience      string    `json:"audience"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
}

type Workloads struct {
	SecretSignIn bool              `json:"secret_signin"`
	Bindings     []WorkloadBinding `json:"bindings"`
}

type SetSecretSignInRequest struct {
	Enabled *bool `json:"enabled"`
}

// SetAgentSigninRequest keeps the raw value so an absent field (400) differs
// from an explicit null (clear).
type SetAgentSigninRequest struct {
	TTLSeconds json.RawMessage `json:"workload_token_ttl_seconds"`
}

type AgentSignin struct {
	ServerCapSeconds int64  `json:"server_cap_seconds"`
	TTLSeconds       *int64 `json:"workload_token_ttl_seconds"`
}

func (a *Admin) workloadRoutes(org string) []adminRow {
	ok := func(body any) []Response { return []Response{{Status: http.StatusOK, Body: body}} }
	noContent := []Response{{Status: http.StatusNoContent}}
	ready := func() bool { return a.Workloads != nil && a.Clients != nil }
	one := org + "/agent-clients/{agent_id}"
	return []adminRow{
		{http.MethodGet, one + "/workloads", "handleListWorkloads", ready, a.inOrg(a.listWorkloads), nil, ok(Workloads{})},
		{http.MethodPost, one + "/workloads", "handleCreateWorkload", ready, a.inOrg(a.orgAdmin(a.createWorkload)), CreateWorkloadRequest{}, []Response{{Status: http.StatusCreated, Body: WorkloadBinding{}}}},
		{http.MethodDelete, one + "/workloads/{binding_id}", "handleDeleteWorkload", ready, a.inOrg(a.orgAdmin(a.deleteWorkload)), nil, noContent},
		{http.MethodPut, one + "/secret-signin", "handleSetSecretSignIn", ready, a.inOrg(a.orgAdmin(a.setSecretSignIn)), SetSecretSignInRequest{}, noContent},
		{http.MethodGet, org + "/agent-signin", "handleGetAgentSignin", ready, a.inOrg(a.getAgentSignin), nil, ok(AgentSignin{})},
		{http.MethodPut, org + "/agent-signin", "handleSetAgentSignin", ready, a.inOrg(a.orgAdmin(a.setAgentSignin)), SetAgentSigninRequest{}, ok(AgentSignin{})},
	}
}

// workloadClient resolves the caller's org and one of its clients that exists,
// or writes the response.
func (a *Admin) workloadClient(w http.ResponseWriter, r *http.Request) (orgID, clientID string, ok bool) {
	orgID, clientID = callerFrom(r).OrgID, agentClientID(r)
	if _, err := a.Clients.Get(r.Context(), orgID, clientID); err != nil {
		clientFail(w, r, err, "read")
		return "", "", false
	}
	return orgID, clientID, true
}

// connectorNames is decoration on a list that works without it, so a failed
// read logs and shows ids only.
func (a *Admin) connectorNames(r *http.Request, orgID string) map[string]string {
	out := map[string]string{}
	if a.Orgs == nil {
		return out
	}
	conns, err := a.Orgs.ListConnectors(r.Context(), orgID)
	if err != nil {
		slog.WarnContext(r.Context(), "web admin: connector names not read", "org_id", orgID, "err", err)
		return out
	}
	for _, c := range conns {
		out[c.ID] = c.Name
	}
	return out
}

func bindingView(b clients.WorkloadBinding, names map[string]string) WorkloadBinding {
	return WorkloadBinding{
		ID: b.ID, ConnectorID: b.ConnectorID, ConnectorName: names[b.ConnectorID],
		Subject: b.Subject, Audience: b.Audience, CreatedBy: b.CreatedBy, CreatedAt: b.CreatedAt,
	}
}

func (a *Admin) listWorkloads(w http.ResponseWriter, r *http.Request) {
	orgID, clientID, ok := a.workloadClient(w, r)
	if !ok {
		return
	}
	rows, err := a.Workloads.ListBindings(r.Context(), orgID, clientID)
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	on, err := a.Workloads.SecretSignIn(r.Context(), orgID, clientID)
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	names := a.connectorNames(r, orgID)
	out := Workloads{SecretSignIn: on, Bindings: make([]WorkloadBinding, 0, len(rows))}
	for _, b := range rows {
		out.Bindings = append(out.Bindings, bindingView(b, names))
	}
	writeJSON(w, http.StatusOK, out)
}

func workloadFieldOK(v string) bool { return v != "" && len(v) <= maxWorkloadField }

func (a *Admin) createWorkload(w http.ResponseWriter, r *http.Request) {
	orgID, clientID, ok := a.workloadClient(w, r)
	if !ok {
		return
	}
	var in CreateWorkloadRequest
	if err := readJSON(r, &in); err != nil {
		refuse(w, http.StatusBadRequest, "body must be a JSON object")
		return
	}
	if in.ConnectorID == "" || !workloadFieldOK(in.Subject) || !workloadFieldOK(in.Audience) {
		refuse(w, http.StatusBadRequest, "connector_id, subject and audience are required; subject and audience are at most 512 bytes")
		return
	}
	b, err := a.Workloads.CreateBinding(r.Context(), clients.WorkloadBinding{
		OrgID: orgID, ClientID: clientID, ConnectorID: in.ConnectorID,
		Subject: in.Subject, Audience: in.Audience, CreatedBy: callerFrom(r).UserID,
	})
	switch {
	case errors.Is(err, clients.ErrConnectorNotOwned):
		refuse(w, http.StatusNotFound, "connector not found")
	case errors.Is(err, clients.ErrWorkloadBindingExists):
		refuse(w, http.StatusConflict, "this subject on this connector already signs in as an agent")
	case err != nil:
		failed(w, r, "internal error", err)
	default:
		writeJSON(w, http.StatusCreated, bindingView(b, a.connectorNames(r, orgID)))
	}
}

func (a *Admin) deleteWorkload(w http.ResponseWriter, r *http.Request) {
	err := a.Workloads.DeleteBinding(r.Context(), callerFrom(r).OrgID, agentClientID(r), r.PathValue("binding_id"))
	switch {
	case errors.Is(err, clients.ErrWorkloadBindingNotFound):
		refuse(w, http.StatusNotFound, "binding not found")
	case err != nil:
		failed(w, r, "internal error", err)
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// setSecretSignIn only turns the secret off: a secret nobody holds is off for
// every grant. Turning it on again is rotate-secret, the one place a new
// secret is shown.
func (a *Admin) setSecretSignIn(w http.ResponseWriter, r *http.Request) {
	orgID, clientID, ok := a.workloadClient(w, r)
	if !ok {
		return
	}
	var in SetSecretSignInRequest
	if err := readJSON(r, &in); err != nil || in.Enabled == nil {
		refuse(w, http.StatusBadRequest, `body must be {"enabled": false}`)
		return
	}
	if *in.Enabled {
		refuse(w, http.StatusBadRequest, "to sign in with a secret again, issue a new one with POST rotate-secret")
		return
	}
	ctx := r.Context()
	bindings, err := a.Workloads.ListBindings(ctx, orgID, clientID)
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	// With no binding the client would have no way to sign in at all; revoking
	// it is the deliberate way to get there.
	if len(bindings) == 0 {
		refuse(w, http.StatusConflict, "add a workload binding before turning secret sign-in off")
		return
	}
	if err := a.Clients.DiscardSecret(ctx, orgID, clientID); err != nil {
		clientFail(w, r, err, "discard secret for")
		return
	}
	slog.WarnContext(ctx, "web admin: agent client secret discarded, secret sign-in is off", "client_id", clientID)
	if err := a.Workloads.SetSecretSignIn(ctx, orgID, clientID, callerFrom(r).UserID, false); err != nil {
		failed(w, r, "secret discarded but not marked off", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) writeAgentSignin(w http.ResponseWriter, r *http.Request, orgID string) {
	ttl, err := a.Workloads.TokenTTL(r.Context(), orgID)
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	out := AgentSignin{ServerCapSeconds: int64(a.WorkloadTokenCap / time.Second)}
	if ttl > 0 {
		secs := int64(ttl / time.Second)
		out.TTLSeconds = &secs
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *Admin) getAgentSignin(w http.ResponseWriter, r *http.Request) {
	a.writeAgentSignin(w, r, callerFrom(r).OrgID)
}

// setAgentSignin lets an org lower, never raise, the host's cap on an
// exchanged token's life; minting takes the minimum anyway, so a host cap
// lowered later still wins.
func (a *Admin) setAgentSignin(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r)
	var in SetAgentSigninRequest
	if err := readJSON(r, &in); err != nil || len(in.TTLSeconds) == 0 {
		refuse(w, http.StatusBadRequest, `body must be {"workload_token_ttl_seconds": <seconds> or null}`)
		return
	}
	if bytes.Equal(in.TTLSeconds, []byte("null")) {
		if err := a.Workloads.SetTokenTTL(r.Context(), c.OrgID, c.UserID, 0); err != nil {
			failed(w, r, "internal error", err)
			return
		}
		a.writeAgentSignin(w, r, c.OrgID)
		return
	}
	var secs int64
	if err := json.Unmarshal(in.TTLSeconds, &secs); err != nil || secs <= 0 || secs > int64(a.WorkloadTokenCap/time.Second) {
		refuse(w, http.StatusBadRequest, "workload_token_ttl_seconds must be a whole number of seconds above 0 and at most server_cap_seconds")
		return
	}
	if err := a.Workloads.SetTokenTTL(r.Context(), c.OrgID, c.UserID, time.Duration(secs)*time.Second); err != nil {
		failed(w, r, "internal error", err)
		return
	}
	a.writeAgentSignin(w, r, c.OrgID)
}

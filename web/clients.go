package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/clients"
)

// AgentClient is an agent's credential as the API shows it. A client's
// redirects, peers and public flag are protocol internals and stay out.
type AgentClient struct {
	ClientID string `json:"client_id"`
	Name     string `json:"name"`
	// IssuedBy is the user id that minted the current secret; omitted when a
	// system minted it.
	IssuedBy string `json:"issued_by,omitempty"`
}

type AgentClientCreated struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"` // shown once, stored only as a hash agent:redact
	Name         string `json:"name"`
}

type AgentSecretRotated struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"` // shown once agent:redact
}

// CreateAgentClientRequest's Name is a display label: an agent is addressed by
// its client id, so nothing may depend on it.
type CreateAgentClientRequest struct {
	Name string `json:"name"`
}

type UpdateAgentClientRequest struct {
	Name string `json:"name" binding:"required"`
}

func (a *Admin) clientRoutes(org string) []adminRow {
	ok := func(body any) []Response { return []Response{{Status: http.StatusOK, Body: body}} }
	ready := func() bool { return a.Clients != nil }
	one := org + "/agent-clients/{agent_id}"
	return []adminRow{
		{http.MethodPost, org + "/agent-clients", "handleCreateAgentClient", ready, a.inOrg(a.orgAdmin(a.createClient)), CreateAgentClientRequest{}, []Response{{Status: http.StatusCreated, Body: AgentClientCreated{}}}},
		{http.MethodGet, org + "/agent-clients", "handleListAgentClients", ready, a.inOrg(a.listClients), nil, ok(ListPage[AgentClient]{})},
		{http.MethodGet, one, "handleGetAgentClient", ready, a.inOrg(a.getClient), nil, ok(AgentClient{})},
		{http.MethodPatch, one, "handleUpdateAgentClient", ready, a.inOrg(a.orgAdmin(a.renameClient)), UpdateAgentClientRequest{}, ok(AgentClient{})},
		{http.MethodDelete, one, "handleDeleteAgentClient", ready, a.inOrg(a.orgAdmin(a.deleteClient)), nil, []Response{{Status: http.StatusNoContent}}},
		{http.MethodPost, one + "/rotate-secret", "handleRotateAgentSecret", ready, a.inOrg(a.orgAdmin(a.rotateClient)), nil, ok(AgentSecretRotated{})},
	}
}

// orgAdmin refuses a caller who is not an admin or owner of the org they act
// in. The host's policy usually decided this already; a host that mounts the
// routes with no policy layer must still not let a member mint a credential.
func (a *Admin) orgAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c := callerFrom(r); !c.Operator && c.Role != authn.RoleAdmin && c.Role != authn.RoleOwner {
			refuse(w, http.StatusForbidden, "an org admin is required")
			return
		}
		next(w, r)
	}
}

// agentClientID builds the client id from the caller's org and the path. The
// "agent:<org>:" prefix is the server's, so the path can name neither another
// org's client nor one of the host's own; clients.Minter checks the registry
// behind it.
func agentClientID(r *http.Request) string {
	return authn.NewAgentClientID(callerFrom(r).OrgID, r.PathValue("agent_id"))
}

// clientFail answers one body for unknown and for another org's client.
func clientFail(w http.ResponseWriter, r *http.Request, err error, action string) {
	switch {
	case errors.Is(err, axa.ErrClientNotFound):
		refuse(w, http.StatusNotFound, "agent not found")
	case errors.Is(err, axa.ErrClientExists):
		refuse(w, http.StatusConflict, "agent already exists")
	case errors.Is(err, clients.ErrGrant):
		failed(w, r, "authorization grant failed; the agent was not created — please retry", err)
	default:
		failed(w, r, "failed to "+action+" agent client", err)
	}
}

func (a *Admin) clientChanged(ctx context.Context, orgID, clientID string, added bool) {
	if a.OnClientChange != nil {
		a.OnClientChange(ctx, orgID, clientID, added)
	}
}

func (a *Admin) createClient(w http.ResponseWriter, r *http.Request) {
	var in CreateAgentClientRequest
	if err := readJSON(r, &in); err != nil {
		refuse(w, http.StatusBadRequest, "body must be a JSON object")
		return
	}
	c := callerFrom(r)
	name := strings.TrimSpace(in.Name)
	creds, err := a.Clients.MintBy(r.Context(), c.OrgID, name, c.UserID)
	if err != nil {
		clientFail(w, r, err, "register")
		return
	}
	a.clientChanged(r.Context(), c.OrgID, creds.ClientID, true)
	writeJSON(w, http.StatusCreated, AgentClientCreated{ClientID: creds.ClientID, ClientSecret: creds.ClientSecret, Name: name})
}

func (a *Admin) listClients(w http.ResponseWriter, r *http.Request) {
	all, err := a.Clients.List(r.Context(), callerFrom(r).OrgID)
	if err != nil {
		failed(w, r, "failed to list agent clients", err)
		return
	}
	out := make([]AgentClient, len(all))
	for i, c := range all {
		out[i] = AgentClient{ClientID: c.ID, Name: c.Name, IssuedBy: c.IssuedBy}
	}
	list(w, "agents", out)
}

func (a *Admin) getClient(w http.ResponseWriter, r *http.Request) {
	c, err := a.Clients.Get(r.Context(), callerFrom(r).OrgID, agentClientID(r))
	if err != nil {
		clientFail(w, r, err, "read")
		return
	}
	writeJSON(w, http.StatusOK, AgentClient{ClientID: c.ID, Name: c.Name})
}

func (a *Admin) renameClient(w http.ResponseWriter, r *http.Request) {
	var in UpdateAgentClientRequest
	if err := readJSON(r, &in); err != nil {
		refuse(w, http.StatusBadRequest, "name required")
		return
	}
	c, err := a.Clients.Rename(r.Context(), callerFrom(r).OrgID, agentClientID(r), in.Name)
	if err != nil {
		clientFail(w, r, err, "update")
		return
	}
	writeJSON(w, http.StatusOK, AgentClient{ClientID: c.ID, Name: c.Name})
}

func (a *Admin) deleteClient(w http.ResponseWriter, r *http.Request) {
	orgID, id := callerFrom(r).OrgID, agentClientID(r)
	if err := a.Clients.RevokeIn(r.Context(), orgID, id); err != nil {
		clientFail(w, r, err, "revoke")
		return
	}
	a.clientChanged(r.Context(), orgID, id, false)
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) rotateClient(w http.ResponseWriter, r *http.Request) {
	c, id := callerFrom(r), agentClientID(r)
	secret, err := a.Clients.Rotate(r.Context(), c.OrgID, id, c.UserID)
	if err != nil {
		clientFail(w, r, err, "rotate secret for")
		return
	}
	// A new secret means secret sign-in is on again. Best-effort: the secret
	// already works, and a miss only leaves the marker showing "off".
	if a.Workloads != nil {
		if err := a.Workloads.SetSecretSignIn(r.Context(), c.OrgID, id, c.UserID, true); err != nil {
			slog.WarnContext(r.Context(), "web admin: secret-off marker not cleared", "client_id", id, "err", err)
		}
	}
	a.clientChanged(r.Context(), c.OrgID, id, true)
	writeJSON(w, http.StatusOK, AgentSecretRotated{ClientID: id, ClientSecret: secret})
}

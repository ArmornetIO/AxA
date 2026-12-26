package web

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/ArmornetIO/axa/clients"
	"github.com/ArmornetIO/axa/enroll"
)

// Enroller is the half of enroll.Service a person's approval needs. The
// machine's half (asking for a code, polling for the credentials) is public
// and the host mounts it outside its authenticated group.
type Enroller interface {
	Pending(ctx context.Context, userCode string) (hostname string, err error)
	Approve(ctx context.Context, userCode, orgID string) (clientID, hostname string, err error)
}

type PendingEnrollment struct {
	Hostname string `json:"hostname"`
}

type ApprovedEnrollment struct {
	ClientID string `json:"client_id"`
	Hostname string `json:"hostname"`
}

func (a *Admin) enrollRoutes(org string) []adminRow {
	ok := func(body any) []Response { return []Response{{Status: http.StatusOK, Body: body}} }
	ready := func() bool { return a.Enroll != nil && a.Clients != nil }
	one := org + "/agent-enroll/{user_code}"
	return []adminRow{
		{http.MethodGet, one, "handleGetAgentEnroll", ready, a.inOrg(a.pendingEnrollment), nil, ok(PendingEnrollment{})},
		{http.MethodPost, one, "handleApproveAgentEnroll", ready, a.inOrg(a.approveEnrollment), nil, ok(ApprovedEnrollment{})},
	}
}

func enrollFail(w http.ResponseWriter, r *http.Request, err error, action string) {
	switch {
	case errors.Is(err, enroll.ErrNotFound):
		refuse(w, http.StatusNotFound, enroll.ErrNotFound.Error())
	case errors.Is(err, clients.ErrGrant):
		failed(w, r, "authorization grant failed; the agent was not created — please retry", err)
	default:
		failed(w, r, "could not "+action+" enrollment", err)
	}
}

func (a *Admin) pendingEnrollment(w http.ResponseWriter, r *http.Request) {
	host, err := a.Enroll.Pending(r.Context(), r.PathValue("user_code"))
	if err != nil {
		enrollFail(w, r, err, "read")
		return
	}
	writeJSON(w, http.StatusOK, PendingEnrollment{Hostname: host})
}

// approveEnrollment mints a credential for the machine that showed the code.
// Any member may, as any member may install an agent, but only a person at a
// screen: a token that could approve would let a leaked token enroll machines.
func (a *Admin) approveEnrollment(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r)
	if c.UserID == "" || c.Restricted {
		refuse(w, http.StatusForbidden, "approve from a signed-in session")
		return
	}
	clientID, host, err := a.Enroll.Approve(r.Context(), r.PathValue("user_code"), c.OrgID)
	if err != nil {
		enrollFail(w, r, err, "approve")
		return
	}
	// Enrollment mints with no issuer; the approver is the person answerable
	// for the credential. Best-effort: the credential already works.
	if err := a.Clients.Registry.Record(r.Context(), clientID, c.OrgID, c.UserID); err != nil {
		slog.WarnContext(r.Context(), "agent enroll: issuer not recorded", "client_id", clientID, "err", err)
	}
	a.clientChanged(r.Context(), c.OrgID, clientID, true)
	writeJSON(w, http.StatusOK, ApprovedEnrollment{ClientID: clientID, Hostname: host})
}

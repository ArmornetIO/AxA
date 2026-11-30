package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/ArmornetIO/axa/authn"
)

// The authorize handlers each decide which flow a browser may start, then
// send it to the issuer: state, nonce and PKCE ride in a pre-auth session the
// callback reads back.

type redirectResponse struct {
	RedirectURL string `json:"redirect_url"`
}

func (h *Handlers) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	var req authorizeRequest
	if err := readJSON(r, &req); err != nil {
		handleError(w, r, errInvalidRequest)
		return
	}
	err := h.orgConnector(r.Context(), req.OrgID, req.ConnectorID)
	if err == nil {
		err = h.redirect(w, r, authn.PreAuthSession{OrgID: req.OrgID, ConnectorID: req.ConnectorID, Intent: req.Intent})
	}
	if err != nil {
		handleError(w, r, err)
	}
}

func (h *Handlers) handleSignupAuthorize(w http.ResponseWriter, r *http.Request) {
	var req signupRequest
	if err := readJSON(r, &req); err != nil {
		handleError(w, r, errInvalidRequest)
		return
	}
	global, err := h.Orgs.IsGlobalConnector(r.Context(), req.ConnectorID)
	switch {
	case err != nil:
		err = fmt.Errorf("check connector: %w", err)
	case !global:
		err = errNotSelfService
	default:
		err = h.redirect(w, r, authn.PreAuthSession{ConnectorID: req.ConnectorID, IsSignup: true, Intent: req.Intent})
	}
	if err != nil {
		handleError(w, r, err)
	}
}

func (h *Handlers) handleInviteAuthorize(w http.ResponseWriter, r *http.Request) {
	if h.Invites == nil {
		handleError(w, r, errInvitesNotConfigured)
		return
	}
	var req inviteAuthorizeRequest
	if err := readJSON(r, &req); err != nil {
		handleError(w, r, errInvalidRequest)
		return
	}
	inv, err := h.Invites.ByToken(r.Context(), req.InviteToken)
	if err != nil {
		err = noInvite(err)
	} else {
		err = usable(inv)
	}
	// The globals are already in the org's list unless it turned one off, and
	// then an invitee may not use it either.
	if err == nil {
		err = h.orgConnector(r.Context(), inv.OrgID, req.ConnectorID)
	}
	if err == nil {
		err = h.redirect(w, r, authn.PreAuthSession{OrgID: inv.OrgID, ConnectorID: req.ConnectorID, InviteID: inv.ID, Intent: req.Intent})
	}
	if err != nil {
		handleError(w, r, err)
	}
}

// orgConnector refuses a connector orgID has not enabled, or an org that does
// not exist.
func (h *Handlers) orgConnector(ctx context.Context, orgID, connectorID string) error {
	exists, err := h.Orgs.OrgExists(ctx, orgID)
	if err != nil || !exists {
		return errUnknownOrg
	}
	connectors, err := h.Orgs.ListConnectorIDs(ctx, orgID)
	if err != nil {
		return fmt.Errorf("list connectors: %w", err)
	}
	if !slices.Contains(connectors, connectorID) {
		return errUnknownConnector
	}
	return nil
}

// redirect starts pre's browser flow and answers with the issuer URL.
func (h *Handlers) redirect(w http.ResponseWriter, r *http.Request, pre authn.PreAuthSession) error {
	if !h.validIntent(pre.Intent) {
		return errUnknownIntent
	}
	u, err := h.startFlow(w, r, pre, BrowserScopeParam())
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, redirectResponse{RedirectURL: u})
	return nil
}

func (h *Handlers) validIntent(s string) bool {
	if s == "" {
		return true
	}
	_, ok := h.Intents[s]
	return ok
}

func (h *Handlers) stepUp(intent string) (authn.StepUpConsumer, string, bool) {
	if h.StepUp == nil {
		return nil, "", false
	}
	return h.StepUp(intent)
}

// StartStepUp returns the issuer URL; the host mounts it on an AUTHENTICATED
// route its policy guards. On failure it has already answered.
func (h *Handlers) StartStepUp(w http.ResponseWriter, r *http.Request, orgID, connectorID, intent string) (string, bool) {
	u, err := h.startStepUp(w, r, orgID, connectorID, intent)
	if err != nil {
		handleError(w, r, err)
		return "", false
	}
	return u, true
}

func (h *Handlers) startStepUp(w http.ResponseWriter, r *http.Request, orgID, connectorID, intent string) (string, error) {
	consumer, pinned, ok := h.stepUp(intent)
	switch {
	case !ok:
		return "", errUnknownIntent
	case consumer == nil:
		return "", errNotConfigured
	case connectorID != pinned:
		return "", errUnknownConnector
	}
	connectors, err := h.Orgs.ListConnectorIDs(r.Context(), orgID)
	if err != nil || !slices.Contains(connectors, pinned) {
		return "", errNotConfigured
	}
	return h.startFlow(w, r, authn.PreAuthSession{OrgID: orgID, ConnectorID: pinned, Intent: intent}, StepUpScopeParam())
}

// startFlow mints state, nonce and PKCE, sets the pre-auth cookie and returns
// the authorize URL.
func (h *Handlers) startFlow(w http.ResponseWriter, r *http.Request, pre authn.PreAuthSession, scope string) (string, error) {
	var err error
	for _, p := range []*string{&pre.State, &pre.Nonce, &pre.CodeVerifier} {
		if *p, err = RandBase64URL(32); err != nil {
			return "", fmt.Errorf("mint flow secret: %w", err)
		}
	}
	pre.ID = uuid.New().String()
	pre.CreatedAt = time.Now()
	pre.ExpiresAt = pre.CreatedAt.Add(preAuthTTL)
	if err := h.PreAuth.Create(r.Context(), pre); err != nil {
		return "", fmt.Errorf("create pre-auth session: %w", err)
	}
	h.cookies().SetPreAuth(w, pre.ID)

	params := url.Values{
		"client_id":             {h.ClientID},
		"redirect_uri":          {h.RedirectURI},
		"response_type":         {"code"},
		"scope":                 {scope},
		"state":                 {pre.State},
		"nonce":                 {pre.Nonce},
		"code_challenge":        {S256Challenge(pre.CodeVerifier)},
		"code_challenge_method": {"S256"},
		"connector_id":          {pre.ConnectorID},
	}
	return h.IssuerURL + "/auth?" + params.Encode(), nil
}

package web

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"

	"github.com/ArmornetIO/axa/authn"
)

// The two ways the issuer's answer arrives: a browser's callback with a code,
// and a workload's token exchange. Each ends in finishSignIn with claims known
// to come from the connector the flow asked for.

// proof is the issuer's verified answer and the flow that asked for it.
type proof struct {
	pre    authn.PreAuthSession
	claims *IDTokenClaims
	tokens *TokenSet
}

func constEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (h *Handlers) handleCallback(w http.ResponseWriter, r *http.Request) {
	ck, err := r.Cookie(h.cookies().PreAuth)
	if err != nil {
		handleError(w, r, errPreAuthMissing)
		return
	}
	defer h.PreAuth.Delete(r.Context(), ck.Value) //nolint:errcheck

	p, err := h.redeemCode(r, ck.Value)
	if err != nil {
		handleError(w, r, err)
		return
	}
	// Before the signup gate, MFA and session issue: a step-up proves an
	// upstream account for a session that already exists, and must not touch it.
	if _, _, isStepUp := h.stepUp(p.pre.Intent); isStepUp {
		h.finishStepUp(w, r, p)
		return
	}
	// The browser picks the connector, so without this another org's connector
	// could answer for this one. Missing means refused.
	if p.claims.ConnectorID == "" || !constEqual(p.claims.ConnectorID, p.pre.ConnectorID) {
		handleError(w, r, fmt.Errorf("%w: token from connector %q, not %q (org %s)",
			errUnableToAuthenticate, p.claims.ConnectorID, p.pre.ConnectorID, p.pre.OrgID))
		return
	}
	h.finishSignIn(w, r, p)
}

// redeemCode trades the callback's code for verified claims, holding them to
// the state and nonce the flow started with.
func (h *Handlers) redeemCode(r *http.Request, preAuthID string) (proof, error) {
	var req callbackRequest
	if err := readJSON(r, &req); err != nil {
		return proof{}, errInvalidRequest
	}
	ctx := r.Context()
	pre, err := h.PreAuth.Get(ctx, preAuthID)
	if err != nil {
		return proof{}, errPreAuthInvalid
	}
	if !constEqual(req.State, pre.State) {
		return proof{}, errStateMismatch
	}
	tokens, err := h.Dex.Exchange(ctx, req.Code, pre.CodeVerifier)
	if err != nil {
		// The response says nothing; the log names invalid_grant, invalid_client
		// or PKCE, or this is undebuggable.
		return proof{}, fmt.Errorf("%w: client %s: %w", errCodeExchangeFailed, h.ClientID, err)
	}
	claims, err := h.Dex.ValidateIDToken(ctx, tokens.IDToken)
	if err != nil {
		return proof{}, fmt.Errorf("%w: %w", errInvalidIDToken, err)
	}
	if !constEqual(claims.Nonce, pre.Nonce) {
		return proof{}, errNonceMismatch
	}
	return proof{pre, claims, tokens}, nil
}

type exchangeRequest struct {
	SubjectToken string `json:"subject_token"`
	// OrgID signs in to that org instead of the workload's own.
	OrgID string `json:"org_id,omitempty"`
}

// handleTokenExchange signs in a workload, such as a CI job, holding a token
// from the one connector ExchangeConnectorID names: RFC 8693 token exchange at
// the issuer, in place of a browser round trip. The issuer verifies the token
// and that connector's allowlist; there is no state or nonce because nothing
// was started here for them to bind.
func (h *Handlers) handleTokenExchange(w http.ResponseWriter, r *http.Request) {
	var req exchangeRequest
	if err := readJSON(r, &req); err != nil || req.SubjectToken == "" {
		handleError(w, r, errInvalidRequest)
		return
	}
	p, err := h.exchange(r.Context(), req)
	if err != nil {
		handleError(w, r, err)
		return
	}
	h.finishSignIn(w, r, p)
}

// exchange verifies a workload's token. With no OrgID it signs up, which an
// account that already exists treats as signing in; with one it is the
// exchange's /authorize, a workspace switch, and only into an org the workload
// already belongs to, so none of finishSignIn's join fallbacks (domain,
// self-register) can admit it.
func (h *Handlers) exchange(ctx context.Context, req exchangeRequest) (proof, error) {
	tokens, err := h.Dex.TokenExchange(ctx, req.SubjectToken, h.ExchangeConnectorID)
	if err != nil {
		return proof{}, fmt.Errorf("%w: connector %s: %w", errExchangeRefused, h.ExchangeConnectorID, err)
	}
	claims, err := h.Dex.ValidateIDToken(ctx, tokens.IDToken)
	if err != nil {
		return proof{}, fmt.Errorf("%w: %w", errInvalidIDToken, err)
	}
	if !constEqual(claims.ConnectorID, h.ExchangeConnectorID) {
		return proof{}, errUnableToAuthenticate
	}
	if req.OrgID == "" {
		return proof{authn.PreAuthSession{IsSignup: true, ConnectorID: h.ExchangeConnectorID}, claims, tokens}, nil
	}
	if _, err := h.Users.GetOrgRole(ctx, claims.Subject, req.OrgID); err != nil {
		return proof{}, fmt.Errorf("%w: %w", ErrNotMember, err)
	}
	return proof{authn.PreAuthSession{OrgID: req.OrgID, ConnectorID: h.ExchangeConnectorID}, claims, tokens}, nil
}

type stepUpResponse struct {
	StepUp   bool   `json:"step_up"`
	ReturnTo string `json:"return_to"`
}

// finishStepUp requires the session's org to match the flow's, binding the
// proof to the browser and org that asked.
func (h *Handlers) finishStepUp(w http.ResponseWriter, r *http.Request, p proof) {
	h.cookies().ClearPreAuth(w)
	returnTo, err := h.stepUpProof(w, r, p)
	if err != nil {
		handleError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, stepUpResponse{StepUp: true, ReturnTo: returnTo})
}

func (h *Handlers) stepUpProof(w http.ResponseWriter, r *http.Request, p proof) (string, error) {
	sess, ok := h.SessionFrom(r)
	if !ok || sess.OrgID != p.pre.OrgID {
		return "", errProofExpired
	}
	consumer, connector, _ := h.stepUp(p.pre.Intent)
	// Both the row and the token must name the pinned connector: the row says
	// what we asked for, the token says who actually answered.
	if consumer != nil && (p.pre.ConnectorID != connector || p.claims.ConnectorID != connector) {
		return "", fmt.Errorf("%w: step-up %s from connector %q, requested %q",
			errProofExpired, p.pre.Intent, p.claims.ConnectorID, p.pre.ConnectorID)
	}
	if consumer == nil || p.claims.UpstreamUserID == "" {
		return "", fmt.Errorf("%w: step-up %s without consumer or upstream id", errNotConfigured, p.pre.Intent)
	}
	return consumer(r.Context(), w, authn.UpstreamProof{
		ConnectorID:    p.claims.ConnectorID,
		UpstreamUserID: p.claims.UpstreamUserID,
		Username:       p.claims.Username,
		SessionSubject: sess.Subject,
		OrgID:          sess.OrgID,
	}), nil
}

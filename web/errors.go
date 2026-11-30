package web

import (
	"errors"
	"log/slog"
	"net/http"
)

// Error is an answer a caller may see. Its status, code and text come from
// errorText, never from the error that caused it, so a response can carry
// neither an address nor a database's message. Wrap one with a cause
// (fmt.Errorf("%w: …", errX, err)) and handleError logs the cause.
type Error int

// The zero Error is ErrInternal, so an unset one fails closed.
const (
	ErrInternal Error = iota

	errInvalidRequest
	errAuthenticationRequired
	errSessionExpired
	// errUnableToAuthenticate hides the real reason, which would enable
	// account or membership enumeration; the cause is only logged.
	errUnableToAuthenticate
	errExchangeRefused
	errUnknownIntent
	errUnknownOrg
	errUnknownConnector
	errNotSelfService
	errNotConfigured
	errGrantFailed

	errPreAuthMissing
	errPreAuthInvalid
	errStateMismatch
	errNonceMismatch
	errCodeExchangeFailed
	errInvalidIDToken
	errProofExpired
	errInvalidLogoutToken

	errInvitesNotConfigured
	errInviteNotFound
	ErrInviteRevoked
	ErrInviteExpired
	ErrInviteAlreadyUsed
	ErrInviteEmailMismatch
	ErrInviteDomainMismatch
	// ErrInviteSubjectMismatch is an invite accepted by anyone but the subject
	// it is bound to.
	ErrInviteSubjectMismatch
	ErrNotMember

	errTOTPEnrolled
	errTOTPNotStarted
	errTOTPNotEnrolled
	errInvalidEnrollCode
	errInvalidCode
	errChallengeExpired
	errChallengeUsed
	errTooManyAttempts
	errWebAuthnUnavailable
	errWebAuthnNotStarted
	errWebAuthnRegistration
	errNoWebAuthnCredentials
	errWebAuthnFailed
	errAuthenticatorViolation

	// numErrors sizes errorText, so a constant without a row is a zero row
	// TestEveryErrorHasText finds. Keep it last.
	numErrors
)

var errorText = [numErrors]struct {
	status        int
	code, message string
}{
	ErrInternal: {http.StatusInternalServerError, "internal", "internal error"},

	errInvalidRequest:         {http.StatusBadRequest, "invalid_request", "malformed or incomplete request"},
	errAuthenticationRequired: {http.StatusUnauthorized, "authentication_required", "authentication required"},
	errSessionExpired:         {http.StatusUnauthorized, "session_expired", "session expired"},
	errUnableToAuthenticate:   {http.StatusForbidden, "unable_to_authenticate", "unable to authenticate"},
	errExchangeRefused:        {http.StatusUnauthorized, "unable_to_authenticate", "unable to authenticate"},
	errUnknownIntent:          {http.StatusBadRequest, "unknown_intent", "unknown intent"},
	errUnknownOrg:             {http.StatusBadRequest, "unknown_org", "unknown org_id"},
	errUnknownConnector:       {http.StatusBadRequest, "unknown_connector", "unknown connector_id"},
	errNotSelfService:         {http.StatusBadRequest, "connector_not_self_service", "connector_id is not available for self-service signup"},
	// The SPA reads this message as a code, so the two stay the same word.
	errNotConfigured: {http.StatusServiceUnavailable, "not_configured", "not_configured"},
	errGrantFailed:   {http.StatusInternalServerError, "grant_failed", "resource created but authorization grant failed; contact support"},

	errPreAuthMissing:     {http.StatusBadRequest, "preauth_missing", "missing pre-auth cookie"},
	errPreAuthInvalid:     {http.StatusBadRequest, "preauth_invalid", "invalid pre-auth session"},
	errStateMismatch:      {http.StatusBadRequest, "state_mismatch", "state mismatch"},
	errNonceMismatch:      {http.StatusBadRequest, "nonce_mismatch", "nonce mismatch"},
	errCodeExchangeFailed: {http.StatusBadGateway, "token_exchange_failed", "token exchange failed"},
	errInvalidIDToken:     {http.StatusBadRequest, "invalid_id_token", "invalid ID token"},
	// The SPA reads this message as a code, so the two stay the same word.
	errProofExpired:       {http.StatusUnauthorized, "proof_expired", "proof_expired"},
	errInvalidLogoutToken: {http.StatusBadRequest, "invalid_logout_token", "invalid logout_token"},

	errInvitesNotConfigured:  {http.StatusServiceUnavailable, "invites_not_configured", "invite store not configured"},
	errInviteNotFound:        {http.StatusBadRequest, "invite_not_found", "invite not found"},
	ErrInviteRevoked:         {http.StatusForbidden, "invite_revoked", "invite has been revoked"},
	ErrInviteExpired:         {http.StatusForbidden, "invite_expired", "invite has expired"},
	ErrInviteAlreadyUsed:     {http.StatusForbidden, "invite_used", "invite has already been used"},
	ErrInviteEmailMismatch:   {http.StatusForbidden, "invite_email_mismatch", "invite is for a different email address"},
	ErrInviteDomainMismatch:  {http.StatusForbidden, "invite_domain_mismatch", "invite is not valid for your email domain"},
	ErrInviteSubjectMismatch: {http.StatusForbidden, "invite_subject_mismatch", "invite is for a different user"},
	ErrNotMember:             {http.StatusForbidden, "not_member", "not a member of this org"},

	errTOTPEnrolled:           {http.StatusConflict, "totp_enrolled", "TOTP already enrolled — delete it first to re-enroll"},
	errTOTPNotStarted:         {http.StatusBadRequest, "totp_not_started", "no pending TOTP setup — call /mfa/totp/setup first"},
	errTOTPNotEnrolled:        {http.StatusUnauthorized, "totp_not_enrolled", "TOTP not enrolled"},
	errInvalidEnrollCode:      {http.StatusUnprocessableEntity, "invalid_code", "invalid code"},
	errInvalidCode:            {http.StatusUnauthorized, "invalid_code", "invalid code"},
	errChallengeExpired:       {http.StatusUnauthorized, "challenge_expired", "challenge expired or not found"},
	errChallengeUsed:          {http.StatusUnauthorized, "challenge_used", "challenge already used"},
	errTooManyAttempts:        {http.StatusTooManyRequests, "too_many_attempts", "too many attempts"},
	errWebAuthnUnavailable:    {http.StatusInternalServerError, "webauthn_unavailable", "webauthn unavailable"},
	errWebAuthnNotStarted:     {http.StatusBadRequest, "webauthn_not_started", "no active WebAuthn session"},
	errWebAuthnRegistration:   {http.StatusUnprocessableEntity, "registration_failed", "registration failed"},
	errNoWebAuthnCredentials:  {http.StatusUnprocessableEntity, "no_webauthn_credentials", "no WebAuthn credentials registered"},
	errWebAuthnFailed:         {http.StatusUnauthorized, "webauthn_failed", "WebAuthn verification failed"},
	errAuthenticatorViolation: {http.StatusUnauthorized, "authenticator_violation", "authenticator security violation"},
}

func (e Error) Error() string { return errorText[e].message }

// Code is the stable word a client branches on; the message may change.
func (e Error) Code() string { return errorText[e].code }

type errorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

// handleError answers err as the Error it wraps, or as ErrInternal when it
// wraps none, and logs whatever else it carries.
func handleError(w http.ResponseWriter, r *http.Request, err error) {
	e, ok := errors.AsType[Error](err)
	switch {
	case !ok:
		e = ErrInternal
		slog.ErrorContext(r.Context(), "auth: request failed", "path", r.URL.Path, "err", err)
	case err != error(e):
		slog.WarnContext(r.Context(), "auth: request refused", "path", r.URL.Path, "code", e.Code(), "err", err)
	}
	t := errorText[e]
	writeJSON(w, t.status, errorResponse{Error: t.message, Code: t.code})
}

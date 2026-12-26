package web

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/directory"
)

// finishSignIn is everything a sign-in does once the issuer's answer is
// verified and known to come from the flow's connector: the account, then an
// MFA challenge or a session.
func (h *Handlers) finishSignIn(w http.ResponseWriter, r *http.Request, p proof) {
	ctx := r.Context()
	orgID, firstLogin, err := h.account(ctx, p.pre, p.claims)
	if err != nil {
		handleError(w, r, fmt.Errorf("sign in %s: %w", p.claims.Subject, err))
		return
	}
	// Before the MFA challenge, like invite redemption: the verified email
	// exists only in this request.
	intentKey, intentResult := h.runIntent(ctx, p.pre.Intent, p.claims.Subject, p.claims.Email)
	resp, err := h.mfaChallenge(ctx, p.claims.Subject, orgID, p.tokens.Expiry)
	status := http.StatusAccepted
	if err == nil && resp == nil {
		status = http.StatusOK
		err = h.startSession(w, r, p.claims, orgID, p.tokens.Expiry)
		resp = map[string]any{
			"subject":       p.claims.Subject,
			"org_id":        orgID,
			"authenticated": true,
			"first_login":   firstLogin,
		}
	}
	if err != nil {
		handleError(w, r, fmt.Errorf("sign in %s: %w", p.claims.Subject, err))
		return
	}
	if status == http.StatusOK && !firstLogin && h.OnSignIn != nil {
		h.OnSignIn(ctx, p.claims.Subject, orgID)
	}
	if intentKey != "" {
		resp[intentKey] = intentResult
	}
	writeJSON(w, status, resp)
}

// account makes sure the user exists and resolves the org the session is for,
// joining it if the flow allows: a first sign-up gets a workspace, a returning
// one its only org, an invitee the invite's. "" is an org-less session.
func (h *Handlers) account(ctx context.Context, pre authn.PreAuthSession, claims *IDTokenClaims) (orgID string, created bool, err error) {
	// Gate before ANY row is written: past this point an org is created and a
	// user upserted, so rejecting later would leave the account behind.
	if !SignupDomainAllowed(h.SignupDomains, claims.Email) {
		return "", false, fmt.Errorf("%w: domain %s is not allowed to sign up", errUnableToAuthenticate, ExtractDomain(claims.Email))
	}
	orgID, created, err = h.signupOrg(ctx, pre, claims.Subject)
	if err != nil {
		return "", false, err
	}
	userID, err := h.Users.UpsertUser(ctx, authn.UserRecord{Subject: claims.Subject, Email: claims.Email})
	if err != nil {
		return "", false, fmt.Errorf("upsert user: %w", err)
	}
	if claims.EmailVerified && claims.Email != "" && h.OnVerifiedEmail != nil {
		if err := h.OnVerifiedEmail(ctx, claims.Subject, claims.Email); err != nil {
			slog.WarnContext(ctx, "auth: verified-email hook failed", "subject", claims.Subject, "err", err)
		}
	}
	switch {
	case created:
		return orgID, true, h.completeSignup(ctx, pre, claims.Subject, userID, orgID)
	case pre.IsSignup:
		slog.InfoContext(ctx, "auth: signup resolved to sign-in",
			"subject", claims.Subject, "org_id", orgID, "connector_id", pre.ConnectorID)
		return orgID, false, nil
	case pre.InviteID != "":
		orgID, err = RedeemInvite(ctx, h.Invites, h.Users, claims.Email, claims.EmailVerified, userID, pre.InviteID)
		return orgID, false, err
	default:
		orgID, err = h.join(ctx, claims, userID, orgID)
		return orgID, false, err
	}
}

// signupOrg is pre's org, except on sign-up, which is also sign-in (/login
// uses it): an existing member is signed in to their only org, or org-less for
// /workspaces, and only someone with no membership gets a new workspace.
func (h *Handlers) signupOrg(ctx context.Context, pre authn.PreAuthSession, subject string) (orgID string, created bool, err error) {
	if !pre.IsSignup {
		return pre.OrgID, false, nil
	}
	scope, err := h.Users.ResolveOrgScope(ctx, subject)
	if err != nil {
		return "", false, fmt.Errorf("resolve org scope: %w", err)
	}
	switch len(scope.Memberships) {
	case 0:
		orgID, err = h.createWorkspace(ctx)
		return orgID, err == nil, err
	case 1:
		return scope.Memberships[0].OrgID, false, nil
	default:
		return pre.OrgID, false, nil
	}
}

func (h *Handlers) createWorkspace(ctx context.Context) (string, error) {
	orgID := uuid.New().String()
	if err := h.Orgs.CreateOrg(ctx, authn.Organization{ID: orgID, Name: "My Workspace", Slug: orgID}); err != nil {
		return "", fmt.Errorf("create org %s: %w", orgID, err)
	}
	if h.OnOrgCreated != nil {
		if err := h.OnOrgCreated(ctx, orgID); err != nil {
			return "", fmt.Errorf("%w: org %s: %w", errGrantFailed, orgID, err)
		}
	}
	return orgID, nil
}

// completeSignup makes the new user their workspace's owner.
func (h *Handlers) completeSignup(ctx context.Context, pre authn.PreAuthSession, subject, userID, orgID string) error {
	if err := h.Users.LinkOrgUser(ctx, orgID, userID, "owner"); err != nil {
		return fmt.Errorf("link owner to org %s: %w", orgID, err)
	}
	// Counted here, not at /signup: that only starts the round trip, and
	// anyone who bounces off the provider's consent screen would inflate it.
	RecordSignup(ctx, pre.ConnectorID)
	if h.OnSignupCompleted != nil {
		if err := h.OnSignupCompleted(ctx, subject, orgID); err != nil {
			slog.WarnContext(ctx, "auth: signup-completed hook failed", "subject", subject, "org_id", orgID, "err", err)
		}
	}
	slog.InfoContext(ctx, "auth: signup completed", "subject", subject, "org_id", orgID, "connector_id", pre.ConnectorID)
	return nil
}

// join returns orgID if the user is a member or can become one by its domain
// allowlist or self-registration, and "" otherwise.
func (h *Handlers) join(ctx context.Context, claims *IDTokenClaims, userID, orgID string) (string, error) {
	if h.isOperator(claims.Subject) {
		return orgID, nil
	}
	if h.Directory != nil && orgID != "" {
		res, err := h.Directory.Join(ctx, directory.SignIn{
			OrgID: orgID, UserID: userID, Subject: claims.Subject, ConnectorID: claims.ConnectorID,
			Email: claims.Email, EmailVerified: claims.EmailVerified,
		})
		if err != nil {
			return "", fmt.Errorf("%w: directory join in org %s: %w", errUnableToAuthenticate, orgID, err)
		}
		if res.Managed {
			if res.Role == "" {
				slog.InfoContext(ctx, "auth: org-less session — not provisioned by the org's directory", "org_id", orgID, "subject", claims.Subject)
				return "", nil
			}
			return orgID, nil
		}
	}
	_, err := h.Users.GetOrgRole(ctx, claims.Subject, orgID)
	// Both mean "no membership row"; matching only one made the join
	// fallbacks unreachable for a first-time invitee.
	if !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, authn.ErrNoMembership) {
		if err != nil {
			return "", fmt.Errorf("%w: membership check in org %s: %w", errUnableToAuthenticate, orgID, err)
		}
		return orgID, nil
	}
	if TryDomainAutoJoin(ctx, h.DomainAllowlist, h.Users, claims.Email, claims.EmailVerified, orgID, userID) == nil ||
		TrySelfRegister(ctx, h.Users, h.selfRegister(ctx), orgID, userID, h.SelfRegisterRole) == nil {
		return orgID, nil
	}
	// An invitee needs a session before a membership; an org-less one is
	// inert, since every org-scoped route refuses it.
	slog.InfoContext(ctx, "auth: org-less session — no membership yet", "org_id", orgID, "subject", claims.Subject)
	return "", nil
}

// mfaChallenge issues a challenge when the subject has MFA enrolled, and
// answers with it; nil means none is needed.
func (h *Handlers) mfaChallenge(ctx context.Context, subject, orgID string, expiry time.Time) (map[string]any, error) {
	if !h.MFA.Enabled || h.MFAChallenges == nil {
		return nil, nil
	}
	enrolled, err := h.isMFAEnrolled(ctx, subject)
	if err != nil {
		return nil, fmt.Errorf("mfa enrollment check: %w", err)
	}
	if !enrolled {
		return nil, nil
	}
	challengeID, methods, err := h.issueMFAChallenge(ctx, subject, orgID, expiry)
	if err != nil {
		return nil, fmt.Errorf("issue mfa challenge: %w", err)
	}
	slog.InfoContext(ctx, "mfa: challenge issued", "subject", subject, "org_id", orgID)
	return map[string]any{"mfa_required": true, "challenge_id": challengeID, "methods": methods}, nil
}

// startSession creates the session and sets its cookie, retiring the one the
// browser held.
func (h *Handlers) startSession(w http.ResponseWriter, r *http.Request, claims *IDTokenClaims, orgID string, expiry time.Time) error {
	ctx := r.Context()
	// The cookie carries sessToken, never the id; only its digest is stored.
	sessToken := uuid.New().String()
	if err := h.Sessions.Create(ctx, authn.SessionRecord{
		ID:          uuid.New().String(),
		Subject:     claims.Subject,
		OrgID:       orgID,
		ConnectorID: claims.ConnectorID, // who answered; the callers held it to the flow's
		ExpiresAt:   expiry,
	}, sessToken); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	// Retire the prior session (anti-fixation). After Create, so a failed
	// sign-in never costs someone the session they had.
	if old, err := r.Cookie(h.cookies().Session); err == nil && old.Value != sessToken {
		h.recordRotation(ctx, old.Value, claims.Subject)
		_ = h.Sessions.Delete(ctx, old.Value)
	}
	h.cookies().SetSession(w, sessToken)
	h.cookies().ClearPreAuth(w)
	return nil
}

// runIntent reports failure but never fails the sign-in over it. Never logs
// the email.
func (h *Handlers) runIntent(ctx context.Context, intent, subject, email string) (key, result string) {
	if intent == "" {
		return "", ""
	}
	fn := h.Intents[intent]
	if fn == nil {
		slog.WarnContext(ctx, "auth: intent with no handler", "intent", intent, "subject", subject)
		return intent, "failed"
	}
	if err := fn(ctx, subject, email); err != nil {
		slog.WarnContext(ctx, "auth: intent from callback failed", "intent", intent, "subject", subject, "err", err)
		return intent, "failed"
	}
	return intent, "queued"
}

// recordRotation logs the discarded session; otherwise a fixation attempt and a
// workspace switch both leave no trace.
func (h *Handlers) recordRotation(ctx context.Context, priorToken, newSubject string) {
	prior, err := h.Sessions.ByTokenHash(ctx, authn.HashSessionToken(priorToken))
	outcome := ClassifyRotation(prior, err, newSubject, time.Now())
	RecordSessionRotation(ctx, outcome)
	switch outcome {
	case RotationUnknown:
		slog.InfoContext(ctx, "auth: sign-in displaced a cookie naming no live session",
			"outcome", outcome, "subject", newSubject)
	case RotationSubjectMismatch:
		// A shared machine does this too, so it warns rather than refusing.
		slog.WarnContext(ctx, "auth: sign-in displaced a live session belonging to a different subject",
			"outcome", outcome, "subject", newSubject,
			"displaced_subject", prior.Subject, "displaced_session_id", prior.ID)
	}
}

// ClassifyRotation treats an expired row as unknown: ByTokenHash ignores
// expiry, and a stale cookie on a shared machine must not page as an attack.
func ClassifyRotation(prior authn.SessionRecord, lookupErr error, newSubject string, now time.Time) string {
	if lookupErr != nil || now.After(prior.ExpiresAt) {
		return RotationUnknown
	}
	if prior.Subject == newSubject {
		return RotationSelf
	}
	return RotationSubjectMismatch
}

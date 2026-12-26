package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ArmornetIO/axa/authn"
)

type stubInvites struct {
	authn.InviteStore
	inv      authn.Invite
	accepted string
}

func (s *stubInvites) ByToken(_ context.Context, token string) (authn.Invite, error) {
	if token != s.inv.Token {
		return authn.Invite{}, authn.ErrNoInvite
	}
	return s.inv, nil
}

func (s *stubInvites) MarkAccepted(_ context.Context, id, _ string) error {
	s.accepted = id
	return nil
}

func acceptAs(t *testing.T, subject string, inv authn.Invite) (*httptest.ResponseRecorder, *stubUsers, *stubInvites) {
	t.Helper()
	users, invites := &stubUsers{}, &stubInvites{inv: inv}
	h := &Handlers{Users: users, Invites: invites}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/invites/accept", strings.NewReader(`{"token":"tok"}`))
	req = req.WithContext(context.WithValue(req.Context(), sessionKey{}, authn.SessionRecord{Subject: subject}))
	rec := httptest.NewRecorder()
	h.handleAcceptInvite(rec, req)
	return rec, users, invites
}

func subjectInvite() authn.Invite {
	return authn.Invite{ID: "i1", OrgID: "org-a", Kind: authn.InviteKindUser, Binding: "Sub-Case", Role: "member",
		Token: "tok", ExpiresAt: time.Now().Add(time.Hour)}
}

func TestAcceptInvite_JoinsTheBoundSubject(t *testing.T) {
	rec, users, invites := acceptAs(t, "Sub-Case", subjectInvite())
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"org-a"`) {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(users.linked) != 1 || users.linked[0] != "org-a" || invites.accepted != "i1" {
		t.Fatalf("linked %v, accepted %q", users.linked, invites.accepted)
	}
}

func TestAcceptInvite_RefusesAnyoneElse(t *testing.T) {
	email := subjectInvite()
	email.Binding = "someone@example.com"
	used := subjectInvite()
	now := time.Now()
	used.AcceptedAt = &now
	for name, c := range map[string]struct {
		subject string
		inv     authn.Invite
	}{
		// Subjects are case-sensitive: folding would let one alias another.
		"another subject":  {"sub-case", subjectInvite()},
		"an email binding": {"someone@example.com", email},
		"already accepted": {"Sub-Case", used},
	} {
		t.Run(name, func(t *testing.T) {
			rec, users, _ := acceptAs(t, c.subject, c.inv)
			if rec.Code != http.StatusForbidden || len(users.linked) != 0 {
				t.Fatalf("status %d, linked %v; want 403 and no membership", rec.Code, users.linked)
			}
		})
	}
}

func TestAcceptInvite_NeedsASession(t *testing.T) {
	h := &Handlers{Invites: &stubInvites{}}
	for _, r := range h.Routes() {
		if r.Path == "/api/auth/invites/accept" {
			rec := httptest.NewRecorder()
			r.Handler.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, r.Path, strings.NewReader(`{"token":"tok"}`)))
			if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
				t.Fatalf("status %d without a session, want 401/403", rec.Code)
			}
			return
		}
	}
	t.Fatal("/api/auth/invites/accept not mounted")
}

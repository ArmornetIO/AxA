package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa/authn"
)

func exchangeHandlers(answered string) (*Handlers, *stubOrgs) {
	orgs := &stubOrgs{}
	return &Handlers{
		ExchangeConnectorID: "ci",
		Sessions:            &stubSessions{},
		Dex:                 stubDex{claims: IDTokenClaims{Subject: "job", ConnectorID: answered}},
		Orgs:                orgs,
		Users:               &stubUsers{},
	}, orgs
}

func postExchange(t *testing.T, h *Handlers, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.handleTokenExchange(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/exchange", strings.NewReader(body)))
	return rec
}

// A first exchange is a signup: the job gets a workspace and a session cookie,
// as a person's first sign-in would.
func TestTokenExchange_SignsUpAndIssuesSession(t *testing.T) {
	h, orgs := exchangeHandlers("ci")
	rec := postExchange(t, h, `{"subject_token":"upstream"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(orgs.created) != 1 {
		t.Fatalf("created orgs %v, want one", orgs.created)
	}
	if !strings.Contains(rec.Header().Get("Set-Cookie"), DefaultCookies.Session+"=") {
		t.Fatalf("no session cookie: %q", rec.Header().Get("Set-Cookie"))
	}
}

// The connector is the server's choice, but the issuer's answer is still
// checked: a token from any other connector must not become a session.
func TestTokenExchange_RefusesAnotherConnector(t *testing.T) {
	h, orgs := exchangeHandlers("github")
	if rec := postExchange(t, h, `{"subject_token":"upstream"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rec.Code)
	}
	if len(orgs.created) != 0 {
		t.Fatal("a refused exchange created an org")
	}
}

func TestTokenExchange_NeedsAToken(t *testing.T) {
	h, _ := exchangeHandlers("ci")
	if rec := postExchange(t, h, `{}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
}

func TestTokenExchange_RouteOnlyWhenConfigured(t *testing.T) {
	has := func(h *Handlers) bool {
		for _, r := range h.Routes() {
			if r.Path == "/api/auth/exchange" {
				return true
			}
		}
		return false
	}
	if has(&Handlers{}) {
		t.Error("/exchange mounted with no ExchangeConnectorID")
	}
	if !has(&Handlers{ExchangeConnectorID: "ci"}) {
		t.Error("/exchange missing with ExchangeConnectorID set")
	}
}

// Naming an org is a workspace switch: into an org the job already belongs
// to, never a way to join one.
func TestTokenExchange_SignsInToAMemberOrg(t *testing.T) {
	h, orgs := exchangeHandlers("ci")
	h.Users = &stubUsers{memberships: []authn.OrgMembership{{OrgID: "org-a", Role: "member"}}}
	rec := postExchange(t, h, `{"subject_token":"upstream","org_id":"org-a"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if len(orgs.created) != 0 {
		t.Fatalf("created orgs %v signing in to an existing one", orgs.created)
	}
}

func TestTokenExchange_RefusesAnOrgItIsNotIn(t *testing.T) {
	h, orgs := exchangeHandlers("ci")
	rec := postExchange(t, h, `{"subject_token":"upstream","org_id":"org-b"}`)
	if rec.Code != http.StatusForbidden || strings.Contains(rec.Header().Get("Set-Cookie"), DefaultCookies.Session+"=") {
		t.Fatalf("status %d, cookie %q; want 403 and no session", rec.Code, rec.Header().Get("Set-Cookie"))
	}
	if len(orgs.created) != 0 {
		t.Fatal("a refused exchange created an org")
	}
}

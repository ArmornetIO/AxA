package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/enroll"
)

// enrollStub approves code "GOOD" by minting through the fixture's minter, as
// enroll.Service does, and records the org it was asked to approve for.
type enrollStub struct {
	f   *clientFixture
	org string
}

func (e *enrollStub) Pending(_ context.Context, code string) (string, error) {
	if code != "GOOD" {
		return "", enroll.ErrNotFound
	}
	return "build-7", nil
}

func (e *enrollStub) Approve(ctx context.Context, code, org string) (string, string, error) {
	if code != "GOOD" {
		return "", "", enroll.ErrNotFound
	}
	e.org = org
	creds, err := e.f.admin.Clients.Mint(ctx, org, "build-7")
	return creds.ClientID, "build-7", err
}

func newEnrollFixture() (*clientFixture, *enrollStub) {
	f := newClientFixture(nil)
	e := &enrollStub{f: f}
	f.admin.Enroll = e
	return f, e
}

const enrollA = "/api/admin/orgs/org-a/agent-enroll/"

func TestEnrollRoutesOffWithoutAService(t *testing.T) {
	f := newClientFixture(nil)
	if w := serve(f.admin, adminA, http.MethodPost, enrollA+"GOOD", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no enroll service: %d", w.Code)
	}
}

func TestEnrollApprovalNeedsASession(t *testing.T) {
	f, e := newEnrollFixture()
	for name, c := range map[string]Caller{
		"a scoped token": {UserID: "u-a", OrgID: "org-a", Role: authn.RoleOwner, Restricted: true, Scopes: []string{"agents:write"}},
		"an agent":       {OrgID: "org-a"},
	} {
		if w := serve(f.admin, c, http.MethodPost, enrollA+"GOOD", ""); w.Code != http.StatusForbidden {
			t.Errorf("%s approved: %d %s", name, w.Code, w.Body)
		}
	}
	if e.org != "" || len(f.broker.byID) != 0 {
		t.Fatalf("a refused approval minted: org %q, clients %v", e.org, f.broker.byID)
	}
}

func TestEnrollApprovesInTheCallersOrgOnly(t *testing.T) {
	f, e := newEnrollFixture()
	member := Caller{UserID: "u-a", OrgID: "org-a", Role: authn.RoleMember}
	if w := serve(f.admin, member, http.MethodPost, "/api/admin/orgs/org-b/agent-enroll/GOOD", ""); w.Code != http.StatusForbidden {
		t.Fatalf("approved into another org: %d", w.Code)
	}
	w := serve(f.admin, member, http.MethodPost, enrollA+"GOOD", "")
	if w.Code != http.StatusOK || e.org != "org-a" || !strings.Contains(w.Body.String(), `"hostname":"build-7"`) {
		t.Fatalf("approve: %d %s (org %q)", w.Code, w.Body, e.org)
	}
	// The approver is recorded as the issuer, and the host is told.
	all, _ := f.admin.Clients.List(context.Background(), "org-a")
	if len(all) != 1 || all[0].IssuedBy != "u-a" || len(f.changes) != 1 {
		t.Fatalf("after approval: %+v, changes %v", all, f.changes)
	}
}

func TestEnrollUnknownCodeIs404(t *testing.T) {
	f, _ := newEnrollFixture()
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		if w := serve(f.admin, adminA, m, enrollA+"NOPE", ""); w.Code != http.StatusNotFound {
			t.Errorf("%s unknown code: %d", m, w.Code)
		}
	}
}

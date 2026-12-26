package web

import (
	"context"
	"net/http"
	"testing"

	"github.com/ArmornetIO/axa/authn"
)

// allowStub keeps entries by id and binds Remove to the org, as the SQL does.
type allowStub struct {
	authn.DomainAllowlistStore
	byID map[string]authn.DomainAllowlistEntry
}

func (s *allowStub) Add(_ context.Context, e authn.DomainAllowlistEntry) (authn.DomainAllowlistEntry, error) {
	e.ID = "d" + e.OrgID + e.Domain
	s.byID[e.ID] = e
	return e, nil
}

func (s *allowStub) Remove(_ context.Context, id, org string) error {
	if e, ok := s.byID[id]; !ok || e.OrgID != org {
		return authn.ErrNoAllowlistEntry
	}
	delete(s.byID, id)
	return nil
}

const allowA = "/api/admin/orgs/org-a/domain-allowlist"

var ownerA = Caller{UserID: "u-a", OrgID: "org-a", Role: authn.RoleOwner}

func TestAllowlistWritesNeedAnOwner(t *testing.T) {
	st := &allowStub{byID: map[string]authn.DomainAllowlistEntry{"x": {ID: "x", OrgID: "org-a"}}}
	a := &Admin{DomainAllowlist: st}
	for _, role := range []string{authn.RoleAdmin, authn.RoleMember, ""} {
		c := Caller{UserID: "u-a", OrgID: "org-a", Role: role}
		if w := serve(a, c, http.MethodPost, allowA, `{"domain":"acme.com","role":"member"}`); w.Code != http.StatusForbidden {
			t.Errorf("role %q added a domain: %d", role, w.Code)
		}
		if w := serve(a, c, http.MethodDelete, allowA+"/x", ""); w.Code != http.StatusForbidden {
			t.Errorf("role %q removed a domain: %d", role, w.Code)
		}
	}
	if len(st.byID) != 1 {
		t.Fatalf("a refused write reached the store: %v", st.byID)
	}
}

func TestAllowlistNeverGrantsOwnerOrASharedDomain(t *testing.T) {
	st := &allowStub{byID: map[string]authn.DomainAllowlistEntry{}}
	a := &Admin{DomainAllowlist: st}
	for _, body := range []string{
		`{"domain":"acme.com","role":"owner"}`,
		`{"domain":"gmail.com","role":"member"}`,
		`{"domain":"co.uk","role":"member"}`,
		`{"domain":"acme.com"}`,
	} {
		if w := serve(a, ownerA, http.MethodPost, allowA, body); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", body, w.Code)
		}
	}
	if w := serve(a, ownerA, http.MethodPost, allowA, `{"domain":" Acme.COM ","role":"admin"}`); w.Code != http.StatusCreated {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if e, ok := st.byID["dorg-aacme.com"]; !ok || e.CreatedBy != "u-a" {
		t.Fatalf("stored %v, want acme.com in org-a by u-a", st.byID)
	}
}

func TestAllowlistRemoveIsBoundToTheOrg(t *testing.T) {
	st := &allowStub{byID: map[string]authn.DomainAllowlistEntry{"theirs": {ID: "theirs", OrgID: "org-b"}}}
	a := &Admin{DomainAllowlist: st}
	if w := serve(a, ownerA, http.MethodDelete, allowA+"/theirs", ""); w.Code != http.StatusNotFound {
		t.Fatalf("removed another org's rule: %d", w.Code)
	}
	if w := serve(a, ownerA, http.MethodDelete, "/api/admin/orgs/org-b/domain-allowlist/theirs", ""); w.Code != http.StatusForbidden {
		t.Fatalf("acted in another org: %d", w.Code)
	}
	if len(st.byID) != 1 {
		t.Fatal("another org's rule was removed")
	}
}

package web

import (
	"context"
	"net/http"
	"testing"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/directory"
	"github.com/ArmornetIO/axa/directory/directorytest"
)

// storeMembers lists the directory test store's memberships, so the routes
// and the directory read one set of people.
type storeMembers struct{ st *directorytest.Store }

func (s storeMembers) ListMembers(_ context.Context, org string) ([]authn.OrgMember, error) {
	var out []authn.OrgMember
	for id, m := range s.st.Members[org] {
		out = append(out, authn.OrgMember{UserID: id, Subject: "sub-" + id, Role: string(m.Role)})
	}
	return out, nil
}

// memberAdmin has org-a with owner o1, admin a1 and member m1, and org-b with
// owner x1.
func memberAdmin(t *testing.T) (*Admin, *directorytest.Store) {
	t.Helper()
	a, st, _ := directoryAdmin(t)
	a.Members = storeMembers{st}
	st.AddMember("org-a", "o1", "owner")
	st.AddMember("org-a", "a1", "admin")
	st.AddMember("org-a", "m1", "member")
	st.AddMember("org-b", "x1", "owner")
	return a, st
}

const membersA = "/api/admin/orgs/org-a/members"

var (
	asOwner  = Caller{UserID: "o1", OrgID: "org-a", Role: authn.RoleOwner}
	asAdmin  = Caller{UserID: "a1", OrgID: "org-a", Role: authn.RoleAdmin}
	asMember = Caller{UserID: "m1", OrgID: "org-a", Role: authn.RoleMember}
)

func patchRole(a *Admin, c Caller, user, role string) int {
	return serve(a, c, http.MethodPatch, membersA+"/"+user, `{"role":"`+role+`"}`).Code
}

func TestMemberWritesNeedAnAdmin(t *testing.T) {
	a, st := memberAdmin(t)
	if code := patchRole(a, asMember, "a1", "member"); code != http.StatusForbidden {
		t.Errorf("a member changed a role: %d", code)
	}
	if w := serve(a, asMember, http.MethodDelete, membersA+"/a1", ""); w.Code != http.StatusForbidden {
		t.Errorf("a member removed someone: %d", w.Code)
	}
	if st.Members["org-a"]["a1"].Role != "admin" {
		t.Fatal("a refused write changed the member")
	}
}

func TestOnlyAnOwnerTouchesTheOwnerRole(t *testing.T) {
	a, st := memberAdmin(t)
	for name, code := range map[string]int{
		"promote self to owner":    patchRole(a, asAdmin, "a1", "owner"),
		"promote another to owner": patchRole(a, asAdmin, "m1", "owner"),
		"demote an owner":          patchRole(a, asAdmin, "o1", "member"),
		"remove an owner":          serve(a, asAdmin, http.MethodDelete, membersA+"/o1", "").Code,
	} {
		if code != http.StatusForbidden {
			t.Errorf("an admin could %s: %d", name, code)
		}
	}
	if st.Members["org-a"]["o1"].Role != "owner" || st.Members["org-a"]["a1"].Role != "admin" {
		t.Fatalf("roles moved: %+v", st.Members["org-a"])
	}
	if code := patchRole(a, asOwner, "a1", "owner"); code != http.StatusNoContent {
		t.Fatalf("an owner could not grant owner: %d", code)
	}
	if code := patchRole(a, asAdmin, "m1", "admin"); code != http.StatusNoContent {
		t.Fatalf("an admin could not promote a member to admin: %d", code)
	}
}

func TestTheLastOwnerStays(t *testing.T) {
	a, st := memberAdmin(t)
	if code := patchRole(a, asOwner, "o1", "admin"); code != http.StatusBadRequest {
		t.Errorf("the last owner was demoted: %d", code)
	}
	// An operator is not a member, so the self-removal rule does not cover it.
	op := Caller{UserID: "op", OrgID: "org-a", Operator: true}
	if w := serve(a, op, http.MethodDelete, membersA+"/o1", ""); w.Code != http.StatusBadRequest {
		t.Errorf("the last owner was removed: %d", w.Code)
	}
	if st.Members["org-a"]["o1"].Role != "owner" {
		t.Fatal("the org has no owner")
	}
}

func TestNobodyRemovesThemselves(t *testing.T) {
	a, _ := memberAdmin(t)
	if w := serve(a, asAdmin, http.MethodDelete, membersA+"/a1", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("self-removal: %d", w.Code)
	}
}

func TestMemberRoutesStayInTheCallersOrg(t *testing.T) {
	a, st := memberAdmin(t)
	if w := serve(a, asOwner, http.MethodDelete, "/api/admin/orgs/org-b/members/x1", ""); w.Code != http.StatusForbidden {
		t.Errorf("acted in another org: %d", w.Code)
	}
	// Another org's person named under the caller's own org is not a member here.
	if w := serve(a, asOwner, http.MethodDelete, membersA+"/x1", ""); w.Code != http.StatusNotFound {
		t.Errorf("another org's member: %d", w.Code)
	}
	if code := patchRole(a, asOwner, "x1", "member"); code != http.StatusNotFound {
		t.Errorf("another org's member role: %d", code)
	}
	if _, ok := st.Members["org-b"]["x1"]; !ok || len(st.Members["org-a"]) != 3 {
		t.Fatalf("membership moved: %+v", st.Members)
	}
}

func TestADirectoryManagedOrgRefusesHandEdits(t *testing.T) {
	a, st := memberAdmin(t)
	st.SetModeDirect("org-a", directory.ModeSCIM)
	if code := patchRole(a, asOwner, "m1", "admin"); code != http.StatusConflict {
		t.Errorf("role change in a managed org: %d", code)
	}
	if w := serve(a, asOwner, http.MethodDelete, membersA+"/m1", ""); w.Code != http.StatusConflict {
		t.Errorf("removal in a managed org: %d", w.Code)
	}
}

func TestRemovalEndsSessionsAndTokens(t *testing.T) {
	a, st := memberAdmin(t)
	if w := serve(a, asAdmin, http.MethodDelete, membersA+"/m1", ""); w.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if _, ok := st.Members["org-a"]["m1"]; ok || st.Sessions["org-a/m1"] != 0 || st.PATs["org-a/m1"] != 0 {
		t.Fatalf("left behind: member %v, sessions %d, tokens %d", ok, st.Sessions["org-a/m1"], st.PATs["org-a/m1"])
	}
}

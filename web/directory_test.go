package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/directory"
	"github.com/ArmornetIO/axa/directory/directorytest"
)

type joinStub struct {
	res directory.JoinResult
	got directory.SignIn
}

func (j *joinStub) Join(_ context.Context, in directory.SignIn) (directory.JoinResult, error) {
	j.got = in
	return j.res, nil
}

// While an org's directory manages it, its answer is final: an existing row
// does not keep in someone the directory left out.
func TestJoinAsksTheDirectoryFirst(t *testing.T) {
	claims := &IDTokenClaims{Subject: "sub", Email: "dana@example.com", EmailVerified: true, ConnectorID: "okta-a"}
	users := &stubUsers{memberships: []authn.OrgMembership{{OrgID: "org-a", Role: "member"}}}
	for name, c := range map[string]struct {
		res  directory.JoinResult
		want string
	}{
		"managed, no role": {directory.JoinResult{Managed: true}, ""},
		"managed, a role":  {directory.JoinResult{Managed: true, Role: "admin"}, "org-a"},
		"not managed":      {directory.JoinResult{}, "org-a"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := &joinStub{res: c.res}
			h := &Handlers{Users: users, Directory: dir}
			got, err := h.join(context.Background(), claims, "u1", "org-a")
			if err != nil || got != c.want {
				t.Fatalf("got %q %v, want %q", got, err, c.want)
			}
			want := directory.SignIn{OrgID: "org-a", UserID: "u1", Subject: "sub", ConnectorID: "okta-a", Email: "dana@example.com", EmailVerified: true}
			if dir.got != want {
				t.Fatalf("directory asked %+v", dir.got)
			}
		})
	}
}

func directoryAdmin(t *testing.T) (*Admin, *directorytest.Store, *directory.Service) {
	t.Helper()
	store := directorytest.NewStore()
	svc, err := directory.New(directory.Config{
		Store: store, Roles: directory.Roles{"owner", "admin", "member"},
		Sealer: directorytest.Sealer{}, Connectors: directorytest.Connectors{},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Admin{Directory: svc, Invites: &inviteStub{}, SCIMBaseURL: "https://example.test/api/scim/v2"}, store, svc
}

func TestDirectoryRoutesAreBoundToTheCallersOrg(t *testing.T) {
	a, _, _ := directoryAdmin(t)
	caller := Caller{UserID: "u1", OrgID: "org-a", Role: "owner"}
	for _, rt := range a.Routes() {
		if !strings.Contains(rt.Path, "/directory") {
			continue
		}
		path := strings.NewReplacer("{org_id}", "org-b", "{id}", "g1").Replace(rt.Path)
		if w := serve(a, caller, rt.Method, path, `{}`); w.Code != http.StatusForbidden {
			t.Errorf("%s %s for another org: %d", rt.Method, rt.Path, w.Code)
		}
	}
}

func TestDirectoryAdminFlow(t *testing.T) {
	a, store, _ := directoryAdmin(t)
	caller := Caller{UserID: "owner1", OrgID: "org-a", Role: "owner"}
	base := "/api/admin/orgs/org-a/directory"

	w := serve(a, caller, http.MethodPost, base+"/scim-token", "")
	var tok SCIMTokenCreated
	if w.Code != http.StatusCreated || json.Unmarshal(w.Body.Bytes(), &tok) != nil || !strings.HasPrefix(tok.Token, "anet_scim_") || tok.BaseURL == "" {
		t.Fatalf("mint: %d %s", w.Code, w.Body)
	}
	w = serve(a, caller, http.MethodGet, base, "")
	var view DirectoryView
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &view) != nil || !view.SCIM.TokenActive || view.Mode != directory.ModeOff {
		t.Fatalf("view: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), tok.Token) {
		t.Fatal("the token is shown once, at minting")
	}

	store.AddMember("org-a", "owner1", "owner")
	w = serve(a, caller, http.MethodPost, base+"/preview", `{"mode":"scim"}`)
	var p DirectoryPreview
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &p) != nil || p.Refused != directory.RefusedNoOwner {
		t.Fatalf("preview with no provisioned owner must refuse: %d %s", w.Code, w.Body)
	}
	if w := serve(a, caller, http.MethodPut, base+"/mode", `{"mode":"scim","preview_hash":"`+p.Hash+`"}`); w.Code != http.StatusConflict {
		t.Fatalf("refused preview committed: %d %s", w.Code, w.Body)
	}
	if w := serve(a, caller, http.MethodPut, base+"/default-role", `{"role":"superuser"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown role: %d", w.Code)
	}

	store.SetModeDirect("org-a", directory.ModeSCIM)
	if w := serve(a, caller, http.MethodPost, "/api/admin/orgs/org-a/invites", `{"kind":"user","binding":"x@example.com","role":"member"}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "directory_managed") {
		t.Fatalf("invite into a directory-managed org: %d %s", w.Code, w.Body)
	}
}

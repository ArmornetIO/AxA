package web

import (
	"context"
	"errors"
	"net/http"
	"slices"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/dex"
	"github.com/ArmornetIO/axa/directory"
)

// MemberLister reads an org's people (pgstore.UserStore).
type MemberLister interface {
	ListMembers(ctx context.Context, orgID string) ([]authn.OrgMember, error)
}

// OrgMember adds the connector a member signs in through, which the subject
// already carries, so a page can join people to providers.
type OrgMember struct {
	authn.OrgMember
	ConnectorID string `json:"connector_id"`
}

type SetMemberRoleRequest struct {
	Role string `json:"role" binding:"required"`
}

func (a *Admin) memberRoutes(org string) []adminRow {
	noContent := []Response{{Status: http.StatusNoContent}}
	ready := func() bool { return a.Members != nil && a.Directory != nil }
	one := org + "/members/{user_id}"
	return []adminRow{
		{http.MethodGet, org + "/members", "handleListOrgMembers", ready, a.inOrg(a.listMembers), nil, []Response{{Status: http.StatusOK, Body: ListPage[OrgMember]{}}}},
		{http.MethodPatch, one, "handlePatchOrgMember", ready, a.inOrg(a.orgAdmin(a.byHand(a.setMemberRole))), SetMemberRoleRequest{}, noContent},
		{http.MethodDelete, one, "handleRemoveOrgMember", ready, a.inOrg(a.orgAdmin(a.byHand(a.removeMember))), nil, noContent},
	}
}

// byHand refuses a change to an org whose people a directory manages: the
// next push would undo it, and the admin would not know why.
func (a *Admin) byHand(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mode, err := a.Directory.Managed(r.Context(), callerFrom(r).OrgID)
		if err != nil {
			failed(w, r, "directory lookup failed", err)
			return
		}
		if mode != directory.ModeOff {
			refuse(w, http.StatusConflict, "directory_managed")
			return
		}
		next(w, r)
	}
}

func (a *Admin) listMembers(w http.ResponseWriter, r *http.Request) {
	members, err := a.Members.ListMembers(r.Context(), callerFrom(r).OrgID)
	if err != nil {
		failed(w, r, "failed to list members", err)
		return
	}
	out := make([]OrgMember, len(members))
	for i, m := range members {
		out[i] = OrgMember{OrgMember: m, ConnectorID: dex.ConnectorOfSubject(m.Subject)}
	}
	list(w, "", out)
}

// targetRole is the role of the member the path names; false after answering
// when there is no such member in the caller's org.
func (a *Admin) targetRole(w http.ResponseWriter, r *http.Request) (string, bool) {
	members, err := a.Members.ListMembers(r.Context(), callerFrom(r).OrgID)
	if err != nil {
		failed(w, r, "failed to read members", err)
		return "", false
	}
	i := slices.IndexFunc(members, func(m authn.OrgMember) bool { return m.UserID == r.PathValue("user_id") })
	if i < 0 {
		refuse(w, http.StatusNotFound, "member not found")
		return "", false
	}
	return members[i].Role, true
}

// ownerTier is the rule an admin cannot cross: only an owner grants the owner
// role or touches someone who holds it, so an admin can promote nobody,
// themselves included, to owner.
func ownerTier(c Caller, roles ...string) bool {
	return c.Operator || c.Role == authn.RoleOwner || !slices.Contains(roles, authn.RoleOwner)
}

func memberFail(w http.ResponseWriter, r *http.Request, err error, last, action string) {
	switch {
	case errors.Is(err, directory.ErrLastOwner):
		refuse(w, http.StatusBadRequest, last)
	case errors.Is(err, directory.ErrNotFound):
		refuse(w, http.StatusNotFound, "member not found")
	default:
		failed(w, r, "failed to "+action, err)
	}
}

func (a *Admin) setMemberRole(w http.ResponseWriter, r *http.Request) {
	var in SetMemberRoleRequest
	if err := readJSON(r, &in); err != nil {
		refuse(w, http.StatusBadRequest, "role is required")
		return
	}
	if !slices.Contains(a.Directory.Roles(), directory.Role(in.Role)) {
		refuse(w, http.StatusBadRequest, "role is not one this org uses")
		return
	}
	was, ok := a.targetRole(w, r)
	if !ok {
		return
	}
	c := callerFrom(r)
	if !ownerTier(c, in.Role, was) {
		refuse(w, http.StatusForbidden, "only an owner can grant or change the owner role")
		return
	}
	// The last-owner check is the directory's, made under the lock its write
	// holds: two admins demoting the last two owners cannot both pass.
	if err := a.Directory.SetRole(r.Context(), c.OrgID, r.PathValue("user_id"), directory.Role(in.Role)); err != nil {
		memberFail(w, r, err, "cannot demote the last owner", "update role")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) removeMember(w http.ResponseWriter, r *http.Request) {
	c, userID := callerFrom(r), r.PathValue("user_id")
	if c.UserID != "" && c.UserID == userID {
		refuse(w, http.StatusBadRequest, "cannot remove yourself")
		return
	}
	was, ok := a.targetRole(w, r)
	if !ok {
		return
	}
	if !ownerTier(c, was) {
		refuse(w, http.StatusForbidden, "only an owner can remove an owner")
		return
	}
	// Through the directory: it also ends the person's sessions and tokens in
	// the org and has the host drop what it granted them.
	if err := a.Directory.Remove(r.Context(), c.OrgID, userID); err != nil {
		memberFail(w, r, err, "cannot remove the last owner", "remove member")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

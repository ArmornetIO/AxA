package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ArmornetIO/axa/directory"
)

// DirectoryJoin is what sign-in asks an org's directory, declared where it is
// consumed.
type DirectoryJoin interface {
	Join(ctx context.Context, in directory.SignIn) (directory.JoinResult, error)
}

// DirectoryView is an org's directory as its admins see it. It names no
// person: who the IdP pushed stays sealed.
type DirectoryView struct {
	Mode        directory.Mode   `json:"mode"`
	DefaultRole directory.Role   `json:"default_role"`
	Roles       []directory.Role `json:"roles"`
	SCIM        SCIMTokenView    `json:"scim"`
	Counts      DirectoryCounts  `json:"counts"`
}

type SCIMTokenView struct {
	TokenActive bool       `json:"token_active"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

type DirectoryCounts struct {
	Users  int `json:"users"`
	Linked int `json:"linked"`
	Groups int `json:"groups"`
}

type DirectoryGroup struct {
	ID          string         `json:"id"`
	DisplayName string         `json:"display_name"`
	Role        directory.Role `json:"role"`
	Members     int            `json:"members"`
}

type SetRoleRequest struct {
	Role directory.Role `json:"role"`
}

type PreviewRequest struct {
	Mode directory.Mode `json:"mode" binding:"required"`
}

type SetModeRequest struct {
	Mode        directory.Mode `json:"mode" binding:"required"`
	PreviewHash string         `json:"preview_hash" binding:"required"`
}

type DirectoryPreview struct {
	Keeps   []DirectoryPreviewRow `json:"keeps"`
	Changes []DirectoryPreviewRow `json:"changes"`
	Gains   []DirectoryPreviewRow `json:"gains"`
	Removes []DirectoryPreviewRow `json:"removes"`
	Refused directory.Refusal     `json:"refused,omitempty"`
	Hash    string                `json:"hash"`
}

type DirectoryPreviewRow struct {
	UserID string         `json:"user_id"`
	From   directory.Role `json:"from,omitempty"`
	To     directory.Role `json:"to,omitempty"`
}

type SCIMTokenCreated struct {
	Token   string `json:"token"`
	BaseURL string `json:"base_url"`
}

func (a *Admin) directoryRoutes(org string) []adminRow {
	ok := func(body any) []Response { return []Response{{Status: http.StatusOK, Body: body}} }
	noContent := []Response{{Status: http.StatusNoContent}}
	dir := func() bool { return a.Directory != nil }
	d := org + "/directory"
	return []adminRow{
		{http.MethodGet, d, "handleGetDirectory", dir, a.inOrg(a.getDirectory), nil, ok(DirectoryView{})},
		{http.MethodPut, d + "/default-role", "handleSetDirectoryDefaultRole", dir, a.inOrg(a.setDefaultRole), SetRoleRequest{}, noContent},
		{http.MethodGet, d + "/groups", "handleListDirectoryGroups", dir, a.inOrg(a.listDirectoryGroups), nil, ok(ListPage[DirectoryGroup]{})},
		{http.MethodPut, d + "/groups/{id}", "handleSetDirectoryGroupRole", dir, a.inOrg(a.setGroupRole), SetRoleRequest{}, noContent},
		{http.MethodPost, d + "/preview", "handlePreviewDirectoryMode", dir, a.inOrg(a.previewMode), PreviewRequest{}, ok(DirectoryPreview{})},
		{http.MethodPut, d + "/mode", "handleSetDirectoryMode", dir, a.inOrg(a.setMode), SetModeRequest{}, noContent},
		{http.MethodPost, d + "/scim-token", "handleMintSCIMToken", dir, a.inOrg(a.mintSCIMToken), nil, []Response{{Status: http.StatusCreated, Body: SCIMTokenCreated{}}}},
		{http.MethodDelete, d + "/scim-token", "handleRevokeSCIMToken", dir, a.inOrg(a.revokeSCIMToken), nil, noContent},
	}
}

// directoryFail maps the directory's sentinels; anything else is the
// server's fault and logged.
func directoryFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, directory.ErrNotFound):
		refuse(w, http.StatusNotFound, "not found")
	case errors.Is(err, directory.ErrUnknownRole):
		refuse(w, http.StatusBadRequest, "role is not one this org uses")
	case errors.Is(err, directory.ErrStalePreview):
		refuse(w, http.StatusConflict, "stale_preview")
	case errors.Is(err, directory.ErrBadTransition):
		refuse(w, http.StatusConflict, "mode change not allowed")
	case errors.Is(err, directory.ErrRefused):
		refuse(w, http.StatusConflict, err.Error())
	default:
		failed(w, r, "directory request failed", err)
	}
}

// directoryManaged answers 409 when the org's people are its directory's,
// so an admin cannot hand out access the IdP never granted.
func (a *Admin) directoryManaged(w http.ResponseWriter, r *http.Request, orgID string) bool {
	if a.Directory == nil {
		return false
	}
	mode, err := a.Directory.Managed(r.Context(), orgID)
	if err != nil {
		failed(w, r, "directory lookup failed", err)
		return true
	}
	if mode != directory.ModeOff {
		refuse(w, http.StatusConflict, "directory_managed")
		return true
	}
	return false
}

func (a *Admin) getDirectory(w http.ResponseWriter, r *http.Request) {
	orgID, ctx := r.PathValue("org_id"), r.Context()
	st, err := a.Directory.Settings(ctx, orgID)
	if err != nil {
		directoryFail(w, r, err)
		return
	}
	tok, err := a.Directory.SCIMTokenStatus(ctx, orgID)
	if err != nil {
		directoryFail(w, r, err)
		return
	}
	c, err := a.Directory.Counts(ctx, orgID)
	if err != nil {
		directoryFail(w, r, err)
		return
	}
	view := DirectoryView{
		Mode: st.Mode, DefaultRole: st.DefaultRole, Roles: a.Directory.Roles(),
		SCIM:   SCIMTokenView{TokenActive: tok.Active},
		Counts: DirectoryCounts{Users: c.Users, Linked: c.Linked, Groups: c.Groups},
	}
	if tok.Active {
		view.SCIM.CreatedAt = &tok.Created
		if !tok.LastUsed.IsZero() {
			view.SCIM.LastUsedAt = &tok.LastUsed
		}
	}
	writeJSON(w, http.StatusOK, view)
}

func (a *Admin) setDefaultRole(w http.ResponseWriter, r *http.Request) {
	var body SetRoleRequest
	if err := readJSON(r, &body); err != nil {
		refuse(w, http.StatusBadRequest, "role is required")
		return
	}
	if err := a.Directory.SetDefaultRole(r.Context(), r.PathValue("org_id"), body.Role); err != nil {
		directoryFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) listDirectoryGroups(w http.ResponseWriter, r *http.Request) {
	orgID := r.PathValue("org_id")
	var items []DirectoryGroup
	for start := 1; ; start += directory.MaxPage {
		groups, total, err := a.Directory.FindGroups(r.Context(), orgID, directory.Filter{}, directory.Page{StartIndex: start, Count: directory.MaxPage})
		if err != nil {
			directoryFail(w, r, err)
			return
		}
		for _, g := range groups {
			items = append(items, DirectoryGroup{ID: g.ID, DisplayName: g.Attrs.DisplayName, Role: g.Role, Members: len(g.Members)})
		}
		if len(groups) == 0 || start+len(groups) > total {
			break
		}
	}
	writeJSON(w, http.StatusOK, ListPage[DirectoryGroup]{Items: items})
}

func (a *Admin) setGroupRole(w http.ResponseWriter, r *http.Request) {
	var body SetRoleRequest
	if err := readJSON(r, &body); err != nil {
		refuse(w, http.StatusBadRequest, "role is required")
		return
	}
	if err := a.Directory.SetGroupRole(r.Context(), r.PathValue("org_id"), r.PathValue("id"), body.Role); err != nil {
		directoryFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func previewRows(in []directory.PreviewRow) []DirectoryPreviewRow {
	out := make([]DirectoryPreviewRow, 0, len(in))
	for _, p := range in {
		out = append(out, DirectoryPreviewRow{UserID: p.UserID, From: p.From, To: p.To})
	}
	return out
}

func (a *Admin) previewMode(w http.ResponseWriter, r *http.Request) {
	var body PreviewRequest
	if err := readJSON(r, &body); err != nil {
		refuse(w, http.StatusBadRequest, "mode is required")
		return
	}
	p, err := a.Directory.Preview(r.Context(), r.PathValue("org_id"), body.Mode, callerFrom(r).UserID)
	if err != nil {
		directoryFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, DirectoryPreview{
		Keeps: previewRows(p.Keeps), Changes: previewRows(p.Changes), Gains: previewRows(p.Gains), Removes: previewRows(p.Removes),
		Refused: p.Refused, Hash: p.Hash,
	})
}

func (a *Admin) setMode(w http.ResponseWriter, r *http.Request) {
	var body SetModeRequest
	if err := readJSON(r, &body); err != nil {
		refuse(w, http.StatusBadRequest, "mode and preview_hash are required")
		return
	}
	if err := a.Directory.SetMode(r.Context(), r.PathValue("org_id"), body.Mode, body.PreviewHash, callerFrom(r).UserID); err != nil {
		directoryFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) mintSCIMToken(w http.ResponseWriter, r *http.Request) {
	tok, err := a.Directory.MintSCIMToken(r.Context(), r.PathValue("org_id"))
	if err != nil {
		directoryFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, SCIMTokenCreated{Token: tok, BaseURL: a.SCIMBaseURL})
}

func (a *Admin) revokeSCIMToken(w http.ResponseWriter, r *http.Request) {
	if err := a.Directory.RevokeSCIMToken(r.Context(), r.PathValue("org_id")); err != nil {
		directoryFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

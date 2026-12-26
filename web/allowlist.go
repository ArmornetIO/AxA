package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/ArmornetIO/axa/authn"
)

// DomainAllowlistEntry is a rule that anyone with a verified address at Domain
// joins the org as Role.
type DomainAllowlistEntry struct {
	ID        string    `json:"id"`
	OrgID     string    `json:"org_id"`
	Domain    string    `json:"domain"`
	Role      string    `json:"role"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

type AddDomainAllowlistRequest struct {
	Domain string `json:"domain" binding:"required"`
	Role   string `json:"role" binding:"required"`
}

func (a *Admin) allowlistRoutes(org string) []adminRow {
	ready := func() bool { return a.DomainAllowlist != nil }
	return []adminRow{
		{http.MethodGet, org + "/domain-allowlist", "handleListDomainAllowlist", ready, a.inOrg(a.listAllowlist), nil, []Response{{Status: http.StatusOK, Body: ListPage[DomainAllowlistEntry]{}}}},
		{http.MethodPost, org + "/domain-allowlist", "handleAddDomainAllowlist", ready, a.inOrg(a.orgOwner(a.addAllowlist)), AddDomainAllowlistRequest{}, []Response{{Status: http.StatusCreated, Body: DomainAllowlistEntry{}}}},
		{http.MethodDelete, org + "/domain-allowlist/{id}", "handleRemoveDomainAllowlist", ready, a.inOrg(a.orgOwner(a.removeAllowlist)), nil, []Response{{Status: http.StatusNoContent}}},
	}
}

// orgOwner refuses a caller who is not an owner of the org they act in: a
// domain rule admits everyone at a company, which is the owner's decision.
func (a *Admin) orgOwner(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c := callerFrom(r); !c.Operator && c.Role != authn.RoleOwner {
			refuse(w, http.StatusForbidden, "an org owner is required")
			return
		}
		next(w, r)
	}
}

func (a *Admin) listAllowlist(w http.ResponseWriter, r *http.Request) {
	entries, err := a.DomainAllowlist.ListByOrg(r.Context(), callerFrom(r).OrgID)
	if err != nil {
		failed(w, r, "failed to list domain allowlist", err)
		return
	}
	out := make([]DomainAllowlistEntry, len(entries))
	for i, e := range entries {
		out[i] = DomainAllowlistEntry(e)
	}
	list(w, "", out)
}

func (a *Admin) addAllowlist(w http.ResponseWriter, r *http.Request) {
	var in AddDomainAllowlistRequest
	if err := readJSON(r, &in); err != nil {
		refuse(w, http.StatusBadRequest, "domain and role are required")
		return
	}
	// Never owner: a rule that makes every colleague an owner hands the org to
	// whoever next gets a mailbox there.
	if in.Role != authn.RoleAdmin && in.Role != authn.RoleMember {
		refuse(w, http.StatusBadRequest, "role must be 'admin' or 'member'")
		return
	}
	domain, err := NormalizeDomain(in.Domain)
	if err != nil {
		refuse(w, http.StatusBadRequest, err.Error())
		return
	}
	c := callerFrom(r)
	entry, err := a.DomainAllowlist.Add(r.Context(), authn.DomainAllowlistEntry{
		OrgID: c.OrgID, Domain: domain, Role: in.Role, CreatedBy: c.UserID,
	})
	if err != nil {
		failed(w, r, "failed to add domain", err)
		return
	}
	writeJSON(w, http.StatusCreated, DomainAllowlistEntry(entry))
}

func (a *Admin) removeAllowlist(w http.ResponseWriter, r *http.Request) {
	err := a.DomainAllowlist.Remove(r.Context(), r.PathValue("id"), callerFrom(r).OrgID)
	if errors.Is(err, authn.ErrNoAllowlistEntry) {
		refuse(w, http.StatusNotFound, "domain not found")
		return
	}
	if err != nil {
		failed(w, r, "failed to remove domain", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

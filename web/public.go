package web

import (
	"errors"
	"net/http"
	"time"

	"github.com/ArmornetIO/axa/authn"
)

// The two reads a sign-in screen makes before anyone is signed in. Both are
// public, so neither says more than the screen shows.

// WorkspaceConnectors is the sign-in choices of the org a workspace slug names.
type WorkspaceConnectors struct {
	OrgID      string                `json:"org_id"`
	Connectors []authn.ConnectorInfo `json:"connectors"`
}

// InvitePreview is what an invite's landing page shows. The address or domain
// the invite is bound to stays out: the link may be forwarded, and the page
// must not tell its holder who it was meant for.
type InvitePreview struct {
	ID        string    `json:"id"`
	OrgID     string    `json:"org_id"`
	OrgSlug   string    `json:"org_slug"`
	Kind      string    `json:"kind"`
	Role      string    `json:"role"`
	ExpiresAt time.Time `json:"expires_at"`
	Valid     bool      `json:"valid"`
}

func (h *Handlers) handleResolveSlugConnectors(w http.ResponseWriter, r *http.Request) {
	if h.Orgs == nil {
		refuse(w, http.StatusServiceUnavailable, "auth not configured")
		return
	}
	orgID, connectors, err := h.Orgs.ResolveSlug(r.Context(), r.PathValue("slug"))
	if errors.Is(err, authn.ErrNoOrg) {
		refuse(w, http.StatusNotFound, "organization not found")
		return
	}
	if err != nil {
		failed(w, r, "failed to resolve org", err)
		return
	}
	writeJSON(w, http.StatusOK, WorkspaceConnectors{OrgID: orgID, Connectors: connectors})
}

func (h *Handlers) handleGetInvite(w http.ResponseWriter, r *http.Request) {
	if h.Invites == nil {
		refuse(w, http.StatusServiceUnavailable, "invite store not configured")
		return
	}
	inv, err := h.Invites.ByToken(r.Context(), r.PathValue("token"))
	if err != nil {
		refuse(w, http.StatusNotFound, "invite not found")
		return
	}
	out := InvitePreview{
		ID: inv.ID, OrgID: inv.OrgID, Kind: inv.Kind, Role: inv.Role, ExpiresAt: inv.ExpiresAt,
		Valid: inv.RevokedAt == nil && time.Now().Before(inv.ExpiresAt) && (inv.Kind != "user" || inv.AcceptedAt == nil),
	}
	if h.Orgs != nil {
		if org, err := h.Orgs.GetOrg(r.Context(), inv.OrgID); err == nil {
			out.OrgSlug = org.Slug
		}
	}
	writeJSON(w, http.StatusOK, out)
}

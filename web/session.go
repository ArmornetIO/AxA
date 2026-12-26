package web

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/ArmornetIO/axa/access"
	"github.com/ArmornetIO/axa/authn"
)

// Orgs holds an orgEntry each, flattened with the host's facts for that org
// when DecorateOrgs is set.
type orgsResponse struct {
	Orgs        []any  `json:"orgs"`
	ActiveOrgID string `json:"active_org_id"`
}

// Name and Slug are omitted when the org lookup failed; the id alone is enough
// to switch.
type orgEntry struct {
	OrgID string `json:"org_id"`
	Role  string `json:"role"`
	Name  string `json:"name,omitempty"`
	Slug  string `json:"slug,omitempty"`
}

// orgsGetter is optional on Handlers.Orgs, so a host's own OrgStore keeps
// compiling: one that reads many orgs at once lists /orgs in one query
// instead of one per membership. pgstore.OrgStore has it.
type orgsGetter interface {
	GetOrgs(ctx context.Context, ids []string) ([]authn.Organization, error)
}

// orgsByID reads the orgs in ids; one that cannot be read is absent, and its
// entry lists without a name.
func (h *Handlers) orgsByID(ctx context.Context, ids []string) map[string]authn.Organization {
	return orgsByID(ctx, h.Orgs, ids)
}

func orgsByID(ctx context.Context, store authn.OrgStore, ids []string) map[string]authn.Organization {
	out := make(map[string]authn.Organization, len(ids))
	if store == nil {
		return out
	}
	if g, ok := store.(orgsGetter); ok {
		orgs, err := g.GetOrgs(ctx, ids)
		if err != nil {
			slog.WarnContext(ctx, "list orgs: names unavailable", "err", err)
		}
		for _, org := range orgs {
			out[org.ID] = org
		}
		return out
	}
	for _, id := range ids {
		if org, err := store.GetOrg(ctx, id); err == nil {
			out[id] = org
		}
	}
	return out
}

// handleListMyOrgs reads memberships: its caller is the one with no session org.
func (h *Handlers) handleListMyOrgs(w http.ResponseWriter, r *http.Request) {
	sess := sessionOf(r)
	ctx := r.Context()
	scope, err := h.Users.ResolveOrgScope(ctx, sess.Subject)
	if err != nil {
		handleError(w, r, fmt.Errorf("list orgs: resolve scope: %w", err))
		return
	}
	ids := make([]string, len(scope.Memberships))
	for i, m := range scope.Memberships {
		ids[i] = m.OrgID
	}
	var facts map[string]any
	if h.DecorateOrgs != nil {
		facts = h.DecorateOrgs(r, SessionView{Subject: sess.Subject, OrgID: sess.OrgID}, ids)
	}
	names := h.orgsByID(ctx, ids)
	orgs := make([]any, 0, len(scope.Memberships))
	for _, m := range scope.Memberships {
		entry := orgEntry{OrgID: m.OrgID, Role: m.Role}
		if org, ok := names[m.OrgID]; ok {
			entry.Name, entry.Slug = org.Name, org.Slug
		}
		fact, ok := facts[m.OrgID]
		if !ok {
			orgs = append(orgs, entry)
			continue
		}
		// A row whose facts fail to encode still switches, so it goes out bare.
		merged, err := flatten(entry, fact)
		if err != nil {
			slog.ErrorContext(ctx, "list orgs: decorate failed", "org_id", m.OrgID, "err", err)
			orgs = append(orgs, entry)
			continue
		}
		orgs = append(orgs, merged)
	}
	writeJSON(w, http.StatusOK, orgsResponse{Orgs: orgs, ActiveOrgID: sess.OrgID})
}

// flatten joins the JSON fields of each part into one object, later parts
// winning.
func flatten(parts ...any) (map[string]json.RawMessage, error) {
	merged := map[string]json.RawMessage{}
	for _, part := range parts {
		raw, err := json.Marshal(part)
		if err == nil {
			err = json.Unmarshal(raw, &merged)
		}
		if err != nil {
			return nil, err
		}
	}
	return merged, nil
}

func (h *Handlers) handleGetSession(w http.ResponseWriter, r *http.Request) {
	// Behind the proxy the access assertion IS the session; a minted cookie would
	// be honoured by every deployment sharing the session table.
	if ac, ok := access.ClaimsFrom(r.Context()); ok {
		role := ""
		if h.isOperator(ac.Subject) {
			role = authn.RoleGodAdmin
		}
		h.writeSession(w, r, SessionView{Subject: ac.Subject, ViaAccess: true},
			sessionBody{Subject: ac.Subject, Authenticated: true, OrgRole: role})
		return
	}

	sess, ok := h.SessionFrom(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, struct {
			Authenticated bool `json:"authenticated"`
		}{})
		return
	}
	orgRole, _ := h.Users.GetOrgRole(r.Context(), sess.Subject, sess.OrgID)
	if h.isOperator(sess.Subject) {
		orgRole = authn.RoleGodAdmin
	}
	// Best-effort, so a host can label the workspace without a second call.
	var orgName string
	if h.Orgs != nil && sess.OrgID != "" {
		if org, err := h.Orgs.GetOrg(r.Context(), sess.OrgID); err == nil {
			orgName = org.Name
		}
	}
	h.writeSession(w, r, SessionView{Subject: sess.Subject, OrgID: sess.OrgID}, sessionBody{
		Subject:       sess.Subject,
		ConnectorID:   sess.ConnectorID,
		OrgID:         sess.OrgID,
		OrgName:       orgName,
		Authenticated: true,
		OrgRole:       orgRole,
	})
}

type sessionBody struct {
	Subject       string `json:"subject"`
	ConnectorID   string `json:"connector_id,omitempty"`
	OrgID         string `json:"org_id"`
	OrgName       string `json:"org_name,omitempty"`
	Authenticated bool   `json:"authenticated"`
	OrgRole       string `json:"org_role"`
}

// writeSession flattens the host's facts into body, so a client reads one
// object however much the host adds. A fact that fails to encode is dropped,
// never the session.
func (h *Handlers) writeSession(w http.ResponseWriter, r *http.Request, view SessionView, body sessionBody) {
	if h.DecorateSession == nil {
		writeJSON(w, http.StatusOK, body)
		return
	}
	merged, err := flatten(body, h.DecorateSession(r, view))
	if err != nil {
		slog.ErrorContext(r.Context(), "session: decorate failed", "err", err)
		writeJSON(w, http.StatusOK, body)
		return
	}
	writeJSON(w, http.StatusOK, merged)
}

func (h *Handlers) handleLogout(w http.ResponseWriter, r *http.Request) {
	ck, err := r.Cookie(h.cookies().Session)
	if err != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// Local only: with no offline_access there is no refresh state at the
	// issuer to revoke. The cookie, not a session id — rows key on its digest.
	_ = h.Sessions.Delete(r.Context(), ck.Value)
	h.cookies().ClearSession(w)
	w.WriteHeader(http.StatusNoContent)
}

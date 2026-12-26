package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/authn/secrethash"
	"github.com/ArmornetIO/axa/clients"
	"github.com/ArmornetIO/axa/dex"
	"github.com/ArmornetIO/axa/directory"
)

// Admin serves the self-service and org-admin endpoints over the identity
// stores: a person's personal access tokens, an org's profile, invites and
// sign-in connectors. These are the routes the ts/ client calls.
//
// Who may call which route is the host's policy, decided before a handler
// runs: Admin trusts the Caller the host attaches with WithCaller. What
// Admin checks itself is every hop below that decision: the org in the path
// must be the caller's, a PAT may never exceed its issuer, and a connector is
// touched only through an org that has it.
type Admin struct {
	PATs    authn.PATStore
	Invites authn.InviteStore
	Orgs    authn.OrgStore
	// Connectors is the broker's store; nil leaves the connector routes off.
	Connectors axa.ConnectorStore
	// IssuerURL fixes every org connector's redirect to the issuer's callback.
	IssuerURL string
	// ProbeClient fetches an OIDC connector's discovery document for the test
	// route. The issuer is an org admin's input, so give it a transport that
	// cannot reach internal addresses; nil leaves the test route off.
	ProbeClient *http.Client
	// OnPATChange is told when a person's token is created or revoked, so the
	// host can warn them: a new token is a new way into their account.
	OnPATChange func(ctx context.Context, userID string, added bool)
	// Directory serves the org's directory settings and SCIM token; nil
	// leaves those routes off. While an org's directory manages it, invites
	// answer 409 directory_managed.
	Directory *directory.Service
	// SCIMBaseURL is the absolute URL an org pastes into its IdP.
	SCIMBaseURL string
	// Users reads the caller's memberships for GET /api/orgs; nil leaves it off.
	Users OrgScopeResolver
	// Clients serves the agent-client routes; nil leaves them off.
	Clients *clients.Minter
	// Workloads serves an org's agent sign-in settings: workload bindings, the
	// secret-off switch and the exchanged-token cap. Nil leaves them off; they
	// also need Clients.
	Workloads clients.WorkloadStore
	// WorkloadTokenCap is the host's cap on an exchanged token's life, the
	// ceiling an org may lower its own to.
	WorkloadTokenCap time.Duration
	// OnClientChange is told when an agent client is minted or rotated (added)
	// or revoked, so the host can warn the org: a new secret is a new way in.
	OnClientChange func(ctx context.Context, orgID, clientID string, added bool)
	// Enroll backs the routes where a member approves a machine that is
	// waiting to enroll (an *enroll.Service). Nil leaves them off; they also
	// need Clients, the minter the service was built with.
	Enroll Enroller
	// DomainAllowlist holds the rules that join everyone at an email domain
	// to an org. Nil leaves its routes off.
	DomainAllowlist authn.DomainAllowlistStore
	// Members lists an org's people for the member routes. Nil leaves them
	// off; role changes and removals also need Directory, whose lock makes
	// the last-owner rule hold.
	Members MemberLister
	// StepUp starts a step-up round trip; set it to Handlers.StartStepUp. Nil
	// answers 503.
	StepUp StepUpStarter
	// Scopes is the host's catalog of token scopes. Empty means a token can
	// be given none.
	Scopes authn.ScopeCatalog
}

// adminRow is one Admin endpoint before its readiness guard wraps it.
type adminRow struct {
	method, path, op string
	ready            func() bool
	fn               http.HandlerFunc
	req              any
	resp             []Response
}

// Caller is who the host's auth chain decided is making the request.
type Caller struct {
	UserID string
	// Subject is the caller's identity-provider subject, which memberships are
	// keyed on.
	Subject string
	// OrgID is the org the caller acts in; every /admin/orgs/{org_id} route
	// refuses another.
	OrgID string
	// Role is the caller's role in OrgID, which bounds the scopes a PAT it
	// issues may hold (Admin.Scopes).
	Role string
	// Scopes, when Restricted, are a token caller's own: a PAT it issues may
	// hold no more, or a token holding only tokens:manage could mint one
	// holding everything its owner's role grants.
	Scopes     []string
	Restricted bool
	// Operator may delete a global connector.
	Operator bool
}

type callerKey struct{}

// WithCaller attaches the caller the host resolved; Admin's handlers read it.
func WithCaller(ctx context.Context, c Caller) context.Context {
	return context.WithValue(ctx, callerKey{}, c)
}

func callerFrom(r *http.Request) Caller {
	c, _ := r.Context().Value(callerKey{}).(Caller)
	return c
}

// ListPage is every collection's shape. A legacy key repeats Items under the
// name an older client reads.
type ListPage[T any] struct {
	Items []T `json:"items"`
}

// PersonalAccessToken is a token as the API shows it: authn.PATToken without
// its hash.
type PersonalAccessToken struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	OrgID      string     `json:"org_id"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func patView(t authn.PATToken) PersonalAccessToken {
	return PersonalAccessToken{
		ID: t.ID, UserID: t.UserID, OrgID: t.OrgID, Name: t.Name, Prefix: t.Prefix,
		Scopes: t.Scopes, CreatedAt: t.CreatedAt,
		ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt,
	}
}

type PATInput struct {
	Name      string     `json:"name"`
	Scopes    []string   `json:"scopes"`
	ExpiresAt *time.Time `json:"expires_at"`
}

type PATCreated struct {
	Token    string              `json:"token"` // shown once; never returned again agent:redact
	Metadata PersonalAccessToken `json:"metadata"`
}

// OrgInvite is authn.Invite with the API's field names; the field order must
// match so a conversion is all it takes.
type OrgInvite struct {
	ID           string     `json:"id"`
	OrgID        string     `json:"org_id"`
	Kind         string     `json:"kind"`
	Binding      string     `json:"binding"`
	Role         string     `json:"role"`
	Token        string     `json:"token"` // agent:redact
	ExpiresAt    time.Time  `json:"expires_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	InvitedBy    string     `json:"invited_by"` // agent:pseudonym
	TargetUserID string     `json:"target_user_id"`
	AcceptedBy   string     `json:"accepted_by"`
	AcceptedAt   *time.Time `json:"accepted_at,omitempty"`
}

type CreateInviteRequest struct {
	Kind    string `json:"kind" binding:"required"`
	Binding string `json:"binding" binding:"required"`
	Role    string `json:"role" binding:"required"`
}

// InviteTTL is how long an invite stays redeemable.
const InviteTTL = 7 * 24 * time.Hour

// Org is the org as GET /api/admin/orgs/{org_id} answers it.
type Org struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Slug string `json:"slug"`
}

type PatchOrgRequest struct {
	Name string `json:"name" binding:"required"`
	Slug string `json:"slug" binding:"required"`
}

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*[a-z0-9]$|^[a-z0-9]$`)

type CreateConnectorRequest struct {
	Type   string          `json:"type" binding:"required"`
	Name   string          `json:"name" binding:"required"`
	Config json.RawMessage `json:"config"`
}

// ListedConnector is one connector of the org's list. The list carries the
// globals too; a client needs to tell them apart so it never offers an org
// admin the delete the handler would refuse.
type ListedConnector struct {
	authn.ConnectorInfo
	Global bool `json:"global"`
}

type SetConnectorDisabledRequest struct {
	Disabled *bool `json:"disabled" binding:"required"`
}

// ConnectorTest is the test route's answer: always 200, so a setup wizard
// that tests before saving renders ok:false rather than "server unreachable".
type ConnectorTest struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// Routes lists every endpoint. One whose store is nil answers 503, so a
// host's route table and docs do not depend on which stores it wired.
func (a *Admin) Routes() []Route {
	ok := func(body any) []Response { return []Response{{Status: http.StatusOK, Body: body}} }
	created := func(body any) []Response { return []Response{{Status: http.StatusCreated, Body: body}} }
	noContent := []Response{{Status: http.StatusNoContent}}
	const org = "/api/admin/orgs/{org_id}"
	pats := func() bool { return a.PATs != nil }
	orgs := func() bool { return a.Orgs != nil }
	invites := func() bool { return a.Invites != nil }
	conns := func() bool { return a.Orgs != nil && a.Connectors != nil }
	probe := func() bool { return conns() && a.ProbeClient != nil }

	rows := []adminRow{
		{http.MethodGet, "/api/tokens", "handleListPATs", pats, a.listPATs, nil, ok(ListPage[PersonalAccessToken]{})},
		{http.MethodGet, "/api/tokens/scopes", "handleListPATScopes", pats, a.listPATScopes, nil, ok(ListPage[string]{})},
		{http.MethodPost, "/api/tokens", "handleCreatePAT", pats, a.createPAT, PATInput{}, created(PATCreated{})},
		{http.MethodDelete, "/api/tokens/{id}", "handleRevokePAT", pats, a.revokePAT, nil, noContent},
		{http.MethodGet, "/api/orgs", "handleListCallerOrgs", func() bool { return a.Users != nil }, a.listMyOrgs, nil, ok(ListPage[MyOrg]{})},
		{http.MethodGet, org, "handleGetOrg", orgs, a.inOrg(a.getOrg), nil, ok(Org{})},
		{http.MethodPatch, org, "handlePatchOrg", orgs, a.inOrg(a.patchOrg), PatchOrgRequest{}, noContent},
		{http.MethodGet, org + "/invites", "handleListInvites", invites, a.inOrg(a.listInvites), nil, ok(ListPage[OrgInvite]{})},
		{http.MethodPost, org + "/invites", "handleCreateInvite", invites, a.inOrg(a.createInvite), CreateInviteRequest{}, created(OrgInvite{})},
		{http.MethodDelete, org + "/invites/{id}", "handleRevokeInvite", invites, a.inOrg(a.revokeInvite), nil, noContent},
		{http.MethodPost, org + "/connectors", "handleCreateConnector", conns, a.inOrg(a.createConnector), CreateConnectorRequest{}, created(object)},
		{http.MethodGet, org + "/connectors", "handleListConnectors", conns, a.inOrg(a.listConnectors), nil, ok(ListPage[ListedConnector]{})},
		{http.MethodDelete, org + "/connectors/{connector_id}", "handleDeleteConnector", conns, a.inOrg(a.deleteConnector), nil, noContent},
		{http.MethodPatch, org + "/connectors/{connector_id}", "handleSetConnectorDisabled", conns, a.inOrg(a.setConnectorDisabled), SetConnectorDisabledRequest{}, noContent},
		{http.MethodPost, org + "/connectors/{connector_id}/test", "handleTestConnector", probe, a.inOrg(a.testConnector), nil, ok(ConnectorTest{})},
	}
	rows = append(rows, a.directoryRoutes(org)...)
	rows = append(rows, a.clientRoutes(org)...)
	rows = append(rows, a.workloadRoutes(org)...)
	rows = append(rows, a.enrollRoutes(org)...)
	rows = append(rows, a.allowlistRoutes(org)...)
	rows = append(rows, a.stepUpRoutes()...)
	rows = append(rows, a.memberRoutes(org)...)
	out := make([]Route, 0, len(rows))
	for _, rw := range rows {
		ready, fn := rw.ready, rw.fn
		out = append(out, Route{
			Method: rw.method, Path: rw.path, OperationID: rw.op, Request: rw.req, Responses: rw.resp,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !ready() {
					refuse(w, http.StatusServiceUnavailable, "not configured")
					return
				}
				fn(w, r)
			}),
		})
	}
	return out
}

// inOrg refuses a request whose {org_id} is not the org the caller acts in:
// the host's policy authorized the caller's role in an org, and this binds
// the path to that same org.
func (a *Admin) inOrg(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c := callerFrom(r); c.OrgID == "" || c.OrgID != r.PathValue("org_id") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

type adminError struct {
	Error string `json:"error"`
}

type createdID struct {
	ID string `json:"id"`
}

func refuse(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, adminError{Error: msg})
}

// failed logs the cause and answers a fixed message, so a response never
// carries a store's error.
func failed(w http.ResponseWriter, r *http.Request, msg string, err error) {
	slog.ErrorContext(r.Context(), "web admin: "+msg, "path", r.URL.Path, "err", err)
	refuse(w, http.StatusInternalServerError, msg)
}

// list writes a ListPage, repeating it under legacyKey when one is given.
func list[T any](w http.ResponseWriter, legacyKey string, items []T) {
	if items == nil {
		items = []T{}
	}
	if legacyKey == "" {
		writeJSON(w, http.StatusOK, ListPage[T]{Items: items})
		return
	}
	page := make(map[string]any, 2)
	page["items"] = items
	page[legacyKey] = items
	writeJSON(w, http.StatusOK, page)
}

func (a *Admin) user(w http.ResponseWriter, r *http.Request) (string, bool) {
	uid := callerFrom(r).UserID
	if uid == "" {
		refuse(w, http.StatusUnauthorized, "no user identity")
	}
	return uid, uid != ""
}

func (a *Admin) changed(ctx context.Context, userID string, added bool) {
	if a.OnPATChange != nil {
		a.OnPATChange(ctx, userID, added)
	}
}

// ── personal access tokens ──────────────────────────────────────────────────

func (a *Admin) listPATs(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.user(w, r)
	if !ok {
		return
	}
	toks, err := a.PATs.ListByUser(r.Context(), uid, r.URL.Query().Get("include_revoked") == "true")
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	out := make([]PersonalAccessToken, len(toks))
	for i, t := range toks {
		out[i] = patView(t)
	}
	list(w, "", out)
}

// grantable is the caller's role entitlement, cut to the caller's own scopes
// when the caller is itself a token.
func (a *Admin) grantable(c Caller) []string {
	scopes := a.Scopes.Grantable(c.Role)
	if c.Restricted {
		scopes = slices.DeleteFunc(scopes, func(s string) bool { return !slices.Contains(c.Scopes, s) })
	}
	return scopes
}

// listPATScopes is what the token form may offer; createPAT is the check.
func (a *Admin) listPATScopes(w http.ResponseWriter, r *http.Request) {
	list(w, "scopes", a.grantable(callerFrom(r)))
}

func (a *Admin) createPAT(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.user(w, r)
	if !ok {
		return
	}
	c := callerFrom(r)
	if c.OrgID == "" {
		refuse(w, http.StatusUnauthorized, "no org scope")
		return
	}
	var in PATInput
	if err := readJSON(r, &in); err != nil {
		refuse(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if strings.TrimSpace(in.Name) == "" {
		refuse(w, http.StatusBadRequest, "name is required")
		return
	}
	for _, s := range in.Scopes {
		if !a.Scopes.Known(s) {
			refuse(w, http.StatusBadRequest, "unknown scope: "+s)
			return
		}
	}
	// A token may never exceed the authority of whoever issues it. This is the
	// check; the scope picker only mirrors it.
	allowed := a.grantable(c)
	var bad []string
	for _, s := range in.Scopes {
		if !slices.Contains(allowed, s) {
			bad = append(bad, s)
		}
	}
	if len(bad) > 0 {
		refuse(w, http.StatusForbidden, "you may not grant scope(s): "+strings.Join(bad, ", "))
		return
	}
	raw, err := authn.GenerateToken(authn.TokenPrefixUser)
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	hash, err := secrethash.HashToken(raw, secrethash.DefaultArgon2Params())
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	tok, err := a.PATs.Create(r.Context(), authn.PATToken{
		UserID: uid, OrgID: c.OrgID, Name: in.Name, Prefix: authn.TokenPrefix(raw),
		TokenHash: hash, Scopes: in.Scopes, ExpiresAt: in.ExpiresAt,
	})
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	a.changed(r.Context(), uid, true)
	writeJSON(w, http.StatusCreated, PATCreated{Token: raw, Metadata: patView(tok)})
}

func (a *Admin) revokePAT(w http.ResponseWriter, r *http.Request) {
	uid, ok := a.user(w, r)
	if !ok {
		return
	}
	err := a.PATs.Revoke(r.Context(), uid, r.PathValue("id"))
	if errors.Is(err, authn.ErrNoPAT) {
		refuse(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		failed(w, r, "internal error", err)
		return
	}
	a.changed(r.Context(), uid, false)
	w.WriteHeader(http.StatusNoContent)
}

// OrgScopeResolver is the slice of authn.UserStore that lists memberships.
type OrgScopeResolver interface {
	ResolveOrgScope(ctx context.Context, subject string) (authn.OrgScope, error)
}

// MyOrg is one of the caller's memberships.
type MyOrg struct {
	OrgID  string `json:"org_id"`
	Name   string `json:"name,omitempty"`
	Slug   string `json:"slug,omitempty"`
	Role   string `json:"role"`
	Active bool   `json:"active"`
}

// listMyOrgs is the session's org list for a caller with no session to
// switch: a token holder picks the org it sends from this.
func (a *Admin) listMyOrgs(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r)
	if c.Subject == "" {
		refuse(w, http.StatusUnauthorized, "no user identity")
		return
	}
	scope, err := a.Users.ResolveOrgScope(r.Context(), c.Subject)
	if err != nil {
		failed(w, r, "failed to resolve memberships", err)
		return
	}
	ids := make([]string, len(scope.Memberships))
	for i, m := range scope.Memberships {
		ids[i] = m.OrgID
	}
	// A name that cannot be read lists the org by id.
	names := orgsByID(r.Context(), a.Orgs, ids)
	out := make([]MyOrg, 0, len(ids))
	for _, m := range scope.Memberships {
		org := names[m.OrgID]
		out = append(out, MyOrg{OrgID: m.OrgID, Name: org.Name, Slug: org.Slug, Role: m.Role, Active: m.OrgID == c.OrgID})
	}
	list(w, "", out)
}

// ── the org ─────────────────────────────────────────────────────────────────

func (a *Admin) getOrg(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("org_id")
	o, err := a.Orgs.GetOrg(r.Context(), id)
	if errors.Is(err, authn.ErrNoOrg) {
		refuse(w, http.StatusNotFound, "organization not found")
		return
	}
	if err != nil {
		failed(w, r, "failed to get org", err)
		return
	}
	writeJSON(w, http.StatusOK, Org{ID: id, Name: o.Name, Slug: o.Slug})
}

func (a *Admin) patchOrg(w http.ResponseWriter, r *http.Request) {
	var req PatchOrgRequest
	if err := readJSON(r, &req); err != nil {
		refuse(w, http.StatusBadRequest, "name and slug required")
		return
	}
	if !slugRe.MatchString(req.Slug) {
		refuse(w, http.StatusBadRequest, "slug must be lowercase alphanumeric with hyphens")
		return
	}
	err := a.Orgs.UpdateOrg(r.Context(), authn.Organization{ID: r.PathValue("org_id"), Name: req.Name, Slug: req.Slug})
	if errors.Is(err, authn.ErrSlugTaken) {
		refuse(w, http.StatusConflict, "slug already taken")
		return
	}
	if err != nil {
		failed(w, r, "failed to update org", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ── invites ─────────────────────────────────────────────────────────────────

func (a *Admin) listInvites(w http.ResponseWriter, r *http.Request) {
	invites, err := a.Invites.ListByOrg(r.Context(), r.PathValue("org_id"))
	if err != nil {
		failed(w, r, "failed to list invites", err)
		return
	}
	out := make([]OrgInvite, len(invites))
	for i, inv := range invites {
		out[i] = OrgInvite(inv)
	}
	list(w, "", out)
}

func (a *Admin) createInvite(w http.ResponseWriter, r *http.Request) {
	if a.directoryManaged(w, r, r.PathValue("org_id")) {
		return
	}
	var body CreateInviteRequest
	if err := readJSON(r, &body); err != nil {
		refuse(w, http.StatusBadRequest, "kind, binding, and role are required")
		return
	}
	switch body.Kind {
	case "user":
	case "domain":
		d, err := NormalizeDomain(body.Binding)
		if err != nil {
			refuse(w, http.StatusBadRequest, err.Error())
			return
		}
		body.Binding = d
	default:
		refuse(w, http.StatusBadRequest, "kind must be 'user' or 'domain'")
		return
	}
	if body.Role != "admin" && body.Role != "member" {
		refuse(w, http.StatusBadRequest, "role must be 'admin' or 'member'")
		return
	}
	token, err := RandBase64URL(32)
	if err != nil {
		failed(w, r, "failed to generate token", err)
		return
	}
	orgID := r.PathValue("org_id")
	inv, err := a.Invites.Create(r.Context(), authn.Invite{
		OrgID: orgID, Kind: body.Kind, Binding: body.Binding, Role: body.Role,
		Token: token, ExpiresAt: time.Now().Add(InviteTTL),
	}, callerFrom(r).UserID)
	if err != nil {
		failed(w, r, "failed to create invite", err)
		return
	}
	writeJSON(w, http.StatusCreated, OrgInvite(inv))
}

func (a *Admin) revokeInvite(w http.ResponseWriter, r *http.Request) {
	err := a.Invites.Revoke(r.Context(), r.PathValue("id"), r.PathValue("org_id"))
	if errors.Is(err, authn.ErrNoInvite) {
		refuse(w, http.StatusNotFound, "invite not found")
		return
	}
	if err != nil {
		failed(w, r, "failed to revoke invite", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ── sign-in connectors ──────────────────────────────────────────────────────

func (a *Admin) createConnector(w http.ResponseWriter, r *http.Request) {
	var req CreateConnectorRequest
	if err := readJSON(r, &req); err != nil {
		refuse(w, http.StatusBadRequest, "type and name required")
		return
	}
	ctx, orgID := r.Context(), r.PathValue("org_id")
	// A global connector's id is its type name. Creating one per org would
	// show the login picker duplicates and could shadow the global row.
	if global, _ := a.Orgs.IsGlobalConnector(ctx, req.Type); global {
		refuse(w, http.StatusConflict, "connector type is a global connector managed by the platform")
		return
	}
	cfg, err := dex.PrepareTenantConnector(req.Type, req.Config, a.IssuerURL)
	if errors.Is(err, dex.ErrInvalidTenantConnector) {
		refuse(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		failed(w, r, "failed to prepare connector config", err)
		return
	}
	conn := axa.Connector{
		ID: req.Type + "-" + orgID, Name: req.Name,
		Config: axa.OpaqueConnectorConfig{Type: req.Type, RawConfig: cfg},
	}
	if err := a.Connectors.Create(ctx, conn); err != nil {
		failed(w, r, "failed to create connector in broker", err)
		return
	}
	if err := a.Orgs.CreateOrgConnector(ctx, orgID, conn.ID, req.Type, req.Name); err != nil {
		failed(w, r, "failed to register connector for org", err)
		return
	}
	writeJSON(w, http.StatusCreated, createdID{ID: conn.ID})
}

func (a *Admin) listConnectors(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	conns, err := a.Orgs.ListConnectors(ctx, r.PathValue("org_id"))
	if err != nil {
		failed(w, r, "failed to list connectors", err)
		return
	}
	out := make([]ListedConnector, len(conns))
	for i, ci := range conns {
		g, _ := a.Orgs.IsGlobalConnector(ctx, ci.ID)
		out[i] = ListedConnector{ci, g}
	}
	list(w, "connectors", out)
}

// orgHas answers whether connectorID is the org's own or a global it may use.
func (a *Admin) orgHas(ctx context.Context, orgID, connectorID string) (bool, error) {
	ids, err := a.Orgs.ListConnectorIDs(ctx, orgID)
	return slices.Contains(ids, connectorID), err
}

func (a *Admin) deleteConnector(w http.ResponseWriter, r *http.Request) {
	ctx, orgID, id := r.Context(), r.PathValue("org_id"), r.PathValue("connector_id")
	global, err := a.Orgs.IsGlobalConnector(ctx, id)
	if err != nil {
		failed(w, r, "failed to verify connector ownership", err)
		return
	}
	if global && !callerFrom(r).Operator {
		refuse(w, http.StatusForbidden, "global connectors can only be managed by platform admins")
		return
	}
	// Before the broker delete: the broker is not org-scoped, so without this
	// any org could delete another's connector by its predictable id.
	has, err := a.orgHas(ctx, orgID, id)
	if err != nil {
		failed(w, r, "failed to verify connector ownership", err)
		return
	}
	if !has {
		refuse(w, http.StatusNotFound, "connector not found")
		return
	}
	if err := a.Connectors.Delete(ctx, id); err != nil {
		failed(w, r, "failed to delete connector from broker", err)
		return
	}
	if err := a.Orgs.DeleteOrgConnector(ctx, orgID, id); err != nil {
		failed(w, r, "failed to remove connector from org", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// setConnectorDisabled is how an org admin opts out of a global connector
// they may not delete. Their own connectors are deleted instead.
func (a *Admin) setConnectorDisabled(w http.ResponseWriter, r *http.Request) {
	var req SetConnectorDisabledRequest
	if err := readJSON(r, &req); err != nil {
		refuse(w, http.StatusBadRequest, "disabled is required")
		return
	}
	ctx, id := r.Context(), r.PathValue("connector_id")
	if global, _ := a.Orgs.IsGlobalConnector(ctx, id); !global {
		refuse(w, http.StatusBadRequest, "only a global connector can be turned off; delete your own instead")
		return
	}
	if err := a.Orgs.SetConnectorDisabled(ctx, r.PathValue("org_id"), id, *req.Disabled); err != nil {
		failed(w, r, "failed to update connector", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) testConnector(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.PathValue("connector_id")
	if has, err := a.orgHas(ctx, r.PathValue("org_id"), id); err != nil || !has {
		writeJSON(w, http.StatusOK, ConnectorTest{Error: "connector not found"})
		return
	}
	conn, err := a.Connectors.Get(ctx, id)
	if err != nil {
		writeJSON(w, http.StatusOK, ConnectorTest{Error: "connector not found"})
		return
	}
	if err := a.probe(ctx, conn); err != nil {
		writeJSON(w, http.StatusOK, ConnectorTest{Error: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, ConnectorTest{OK: true})
}

// probe fetches an OIDC connector's discovery document; other types pass,
// since the broker already holds them. The answer is two words, so the route
// is no port-scan oracle; the detail goes to the log.
func (a *Admin) probe(ctx context.Context, conn axa.Connector) error {
	cfg, ok := conn.Config.(axa.OpaqueConnectorConfig)
	if !ok || cfg.Type != "oidc" {
		return nil
	}
	// "issuer" is Dex's key; reading "issuerURL" failed every real config.
	var raw struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(cfg.RawConfig, &raw); err != nil {
		return fmt.Errorf("could not parse connector config: %w", err)
	}
	if raw.Issuer == "" {
		return errors.New("OIDC connector has no issuer")
	}
	discovery, err := discoveryURL(raw.Issuer)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discovery, nil)
	if err != nil {
		return fmt.Errorf("could not build discovery request: %w", err)
	}
	resp, err := a.ProbeClient.Do(req)
	if err != nil {
		slog.InfoContext(ctx, "connector probe failed", "connector_id", conn.ID, "err", err)
		return errors.New("issuer unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		slog.InfoContext(ctx, "connector probe failed", "connector_id", conn.ID, "status", resp.StatusCode)
		return errors.New("issuer returned a bad response")
	}
	return nil
}

// discoveryURL refuses a query or fragment, which would swallow the appended
// path and send the probe somewhere other than the discovery document.
func discoveryURL(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return "", errors.New("issuer must be an https URL with no query or fragment")
	}
	return u.JoinPath(".well-known/openid-configuration").String(), nil
}

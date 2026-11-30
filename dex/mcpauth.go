package dex

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ArmornetIO/axa"
)

// MCPResources is the host's registry of MCP servers this issuer mints tokens
// for. A resource parameter naming anything else is refused.
type MCPResources interface {
	// Known reports whether uri is a registered resource, compared exactly
	// as the client sent it.
	Known(ctx context.Context, uri string) bool
}

// MCPConfig makes the broker an authorization server MCP clients can use
// with no prior setup (see README "MCP clients").
type MCPConfig struct {
	// Resources turns it on; nil leaves the broker as it was.
	Resources MCPResources

	// DynamicRegistration serves RFC 7591 registration of public clients at
	// <issuer>/register. Off unless set: the endpoint is unauthenticated, and
	// every call stores a client.
	DynamicRegistration bool
}

const (
	grantAuthorizationCode = "authorization_code"
	grantRefreshToken      = "refresh_token"
	crossClientScope       = "audience:server:client_id:"
	maxRegistrationBody    = 64 << 10
	maxRedirectURIs        = 10
	maxClientName          = 200
)

// mcpAuth adds to Dex what MCP clients need from an authorization server: a
// metadata document that advertises it, client registration, RFC 8707
// resource indicators, mandatory S256 PKCE and RFC 9207's iss. Everything it
// does not take reaches Dex unchanged.
type mcpAuth struct {
	issuer    string
	path      string // the issuer URL's path, "" at a host's root
	resources MCPResources
	// register stores a public client; nil when registration is off.
	register func(context.Context, axa.Client) (string, error)
	now      func() time.Time
}

func newMCPAuth(cfg Config, b *broker) (mcpAuth, error) {
	u, err := url.Parse(cfg.IssuerURL)
	if err != nil {
		return mcpAuth{}, err
	}
	m := mcpAuth{
		issuer:    cfg.IssuerURL,
		path:      strings.TrimSuffix(u.Path, "/"),
		resources: cfg.MCP.Resources,
		now:       time.Now,
	}
	if cfg.MCP.DynamicRegistration {
		m.register = func(ctx context.Context, c axa.Client) (string, error) {
			return b.Clients().Create(ctx, c)
		}
	}
	return m, nil
}

func (m mcpAuth) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == m.path+"/.well-known/openid-configuration",
			// RFC 8414 §3.1 inserts the well-known segment before the
			// issuer's path, so the host routes this one here from its root.
			p == "/.well-known/oauth-authorization-server"+m.path:
			m.discovery(w, r, next)
		case p == m.path+"/register" && m.register != nil:
			m.registerClient(w, r)
		case p == m.path+"/token":
			m.token(w, r, next)
		case p == m.path+"/auth" || m.isConnectorAuth(p):
			m.authorize(w, r, next)
		default:
			next.ServeHTTP(issWriter{w, m.issuer}, r)
		}
	})
}

// isConnectorAuth is /auth/{connector}, where Dex parses the request; not
// /auth/{connector}/login, which carries only the stored request's id.
func (m mcpAuth) isConnectorAuth(p string) bool {
	rest, ok := strings.CutPrefix(p, m.path+"/auth/")
	return ok && rest != "" && !strings.Contains(rest, "/")
}

func (m mcpAuth) discovery(w http.ResponseWriter, r *http.Request, next http.Handler) {
	inner := r.Clone(r.Context())
	inner.URL.Path, inner.URL.RawPath = m.path+"/.well-known/openid-configuration", ""
	rec := httptest.NewRecorder()
	next.ServeHTTP(rec, inner)

	var doc map[string]any
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &doc) != nil {
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		return
	}
	doc["client_id_metadata_document_supported"] = true
	doc["authorization_response_iss_parameter_supported"] = true
	// Dex still accepts plain from its other clients; MCP clients may not use it.
	doc["code_challenge_methods_supported"] = []string{"S256"}
	if methods, _ := doc["token_endpoint_auth_methods_supported"].([]any); !slices.Contains(methods, any("none")) {
		doc["token_endpoint_auth_methods_supported"] = append(methods, "none")
	}
	if m.register != nil {
		doc["registration_endpoint"] = m.issuer + "/register"
	}
	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		http.Error(w, "discovery", http.StatusInternalServerError)
		return
	}
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// authorize edits the parsed form in place: Dex's own ParseForm is then a
// no-op, and both handlers read r.Form.
func (m mcpAuth) authorize(w http.ResponseWriter, r *http.Request, next http.Handler) {
	if err := r.ParseForm(); err != nil {
		next.ServeHTTP(issWriter{w, m.issuer}, r)
		return
	}
	clientID := r.Form.Get("client_id")
	if isMCPClient(clientID) && (r.Form.Get("code_challenge") == "" || r.Form.Get("code_challenge_method") != "S256") {
		http.Error(w, "invalid_request: PKCE with code_challenge_method S256 is required", http.StatusBadRequest)
		return
	}
	if _, err := m.mapResource(r.Context(), r.Form); err != nil {
		http.Error(w, "invalid_target: "+err.Error(), http.StatusBadRequest)
		return
	}
	next.ServeHTTP(issWriter{w, m.issuer}, r.WithContext(withRequester(r.Context(), clientID)))
}

// token reads the client as Dex's withClient does, Basic auth first, so the
// requester it hands GetClient is the client Dex authenticates.
func (m mcpAuth) token(w http.ResponseWriter, r *http.Request, next http.Handler) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		next.ServeHTTP(w, r)
		return
	}
	clientID := r.PostForm.Get("client_id")
	if id, _, ok := r.BasicAuth(); ok {
		if u, err := url.QueryUnescape(id); err == nil {
			clientID = u
		}
	}
	// Their public-client secret is accepted empty, so any other grant
	// (client_credentials above all) would mint tokens for anyone.
	if g := r.PostForm.Get("grant_type"); isMCPClient(clientID) && g != grantAuthorizationCode && g != grantRefreshToken {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "this client may use only the authorization_code and refresh_token grants")
		return
	}
	mapped, err := m.mapResource(r.Context(), r.PostForm)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_target", err.Error())
		return
	}
	if mapped {
		// Dex reads most fields from PostForm, but client_credentials reads scope from Form.
		r.Form.Set("scope", r.PostForm.Get("scope"))
	}
	next.ServeHTTP(w, r.WithContext(withRequester(r.Context(), clientID)))
}

// mapResource turns resource=<uri> into the cross-client scope Dex takes an
// audience from, with the openid it requires. On a refresh the scope must be
// one the grant already holds, so a token cannot be re-pointed at a new resource.
func (m mcpAuth) mapResource(ctx context.Context, form url.Values) (bool, error) {
	res := form["resource"]
	switch {
	case len(res) == 0:
		return false, nil
	case len(res) > 1:
		return false, errors.New("one resource per request")
	case !m.resources.Known(ctx, res[0]):
		return false, errors.New("resource is not registered")
	}
	scopes := strings.Fields(form.Get("scope"))
	for _, s := range []string{"openid", crossClientScope + res[0]} {
		if !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	form.Set("scope", strings.Join(scopes, " "))
	form.Del("resource")
	return true, nil
}

type registrationRequest struct {
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
}

type registrationResponse struct {
	ClientID         string `json:"client_id"`
	ClientIDIssuedAt int64  `json:"client_id_issued_at"`
	registrationRequest
}

// registerClient is RFC 7591 for public clients only: a registered client
// has no secret to keep, so it proves itself with PKCE.
func (m mcpAuth) registerClient(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req registrationRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRegistrationBody)).Decode(&req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "body is not a JSON client metadata object")
		return
	}
	if code, desc := req.check(); code != "" {
		writeOAuthError(w, http.StatusBadRequest, code, desc)
		return
	}
	req.TokenEndpointAuthMethod = "none"
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{grantAuthorizationCode, grantRefreshToken}
	}
	if len(req.ResponseTypes) == 0 {
		req.ResponseTypes = []string{"code"}
	}
	id := registeredClientPrefix + rand.Text()
	name := req.ClientName
	if name == "" {
		name = id
	}
	if _, err := m.register(r.Context(), axa.Client{ID: id, Name: name, RedirectURIs: req.RedirectURIs, Public: true}); err != nil {
		slog.ErrorContext(r.Context(), "dex: client registration failed", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	body, err := json.Marshal(registrationResponse{ClientID: id, ClientIDIssuedAt: m.now().Unix(), registrationRequest: req})
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	writeExchange(w, http.StatusCreated, body)
}

func (req registrationRequest) check() (code, desc string) {
	switch {
	case len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > maxRedirectURIs:
		return "invalid_redirect_uri", "between 1 and 10 redirect_uris are required"
	case req.TokenEndpointAuthMethod != "" && req.TokenEndpointAuthMethod != "none":
		return "invalid_client_metadata", "only public clients (token_endpoint_auth_method none) may register"
	case len(req.ClientName) > maxClientName:
		return "invalid_client_metadata", "client_name is too long"
	}
	for _, u := range req.RedirectURIs {
		if !validRedirectURI(u) {
			return "invalid_redirect_uri", "redirect_uris must be https, or http on a loopback host"
		}
	}
	for _, g := range req.GrantTypes {
		if g != grantAuthorizationCode && g != grantRefreshToken {
			return "invalid_client_metadata", "grant_types may hold only authorization_code and refresh_token"
		}
	}
	for _, t := range req.ResponseTypes {
		if t != "code" {
			return "invalid_client_metadata", "response_types may hold only code"
		}
	}
	return "", ""
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	body, _ := json.Marshal(struct {
		Error       string `json:"error"`
		Description string `json:"error_description,omitempty"`
	}{code, desc})
	writeExchange(w, status, body)
}

// issWriter adds RFC 9207's iss to an authorization response: a redirect off
// the issuer that carries code or error. Dex's own hops are relative or under
// the issuer, and an upstream IdP's login URL carries neither.
type issWriter struct {
	http.ResponseWriter
	issuer string
}

func (w issWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w issWriter) WriteHeader(code int) {
	if code >= 300 && code < 400 {
		w.addIss()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w issWriter) addIss() {
	loc := w.Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil || !u.IsAbs() || loc == w.issuer || strings.HasPrefix(loc, w.issuer+"/") {
		return
	}
	q := u.Query()
	if !q.Has("code") && !q.Has("error") {
		return
	}
	q.Set("iss", w.issuer)
	u.RawQuery = q.Encode()
	w.Header().Set("Location", u.String())
}

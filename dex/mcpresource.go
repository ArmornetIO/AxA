package dex

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/ArmornetIO/axa/authn"
)

// MCPResourceServer is the resource-server half of MCPConfig: it checks the
// tokens MCP clients bring to a host's per-tenant MCP endpoints. Each tenant's
// endpoint is Base + <tenant>, its canonical resource URI (RFC 8707); a token
// bound to one opens that endpoint and nothing else, whatever scopes other
// routes check.
type MCPResourceServer struct {
	Verifier *oidc.IDTokenVerifier
	// Base is the endpoints' URI prefix, origin and path, ending in "/"; see
	// MCPResourceBase.
	Base string
	// Scope is the one scope the claims carry, so routes outside the endpoint
	// that check a scope refuse the token there too.
	Scope string
	// RequestPath maps a request to the path compared with Base's, for a host
	// that serves an alias of its API; nil is r.URL.Path.
	RequestPath func(*http.Request) string
}

// MCPResourceBase is the endpoints' URI prefix for an issuer: the issuer's
// origin + path, which must end in "/".
func MCPResourceBase(issuerURL, path string) string {
	u, err := url.Parse(issuerURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + path
}

// Tenant is the tenant a resource URI names, or "".
func (s MCPResourceServer) Tenant(resource string) string {
	t, ok := strings.CutPrefix(resource, s.Base)
	if s.Base == "" || !ok || t == "" || strings.ContainsAny(t, "/?#") {
		return ""
	}
	return t
}

// Known reports whether uri is a tenant's endpoint: the hosted half of an
// MCPResources.
func (s MCPResourceServer) Known(_ context.Context, uri string) bool { return s.Tenant(uri) != "" }

func (s MCPResourceServer) path() string {
	u, err := url.Parse(s.Base)
	if err != nil {
		return ""
	}
	return u.Path
}

type mcpClaims struct{ subject, tenant, scope string }

func (c *mcpClaims) Subject() string  { return c.subject }
func (c *mcpClaims) OrgID() string    { return c.tenant }
func (c *mcpClaims) Groups() []string { return nil }
func (c *mcpClaims) Scopes() []string { return []string{c.scope} }

// Authenticate passes on anything that is not a verified token for one of the
// endpoints, so the other providers in a chain still own theirs.
func (s *MCPResourceServer) Authenticate(ctx context.Context, r *http.Request) (authn.Claims, error) {
	raw := authn.BearerToken(r)
	path := r.URL.Path
	if s.RequestPath != nil {
		path = s.RequestPath(r)
	}
	prefix := s.path()
	// Checked before verifying, so every other bearer request is not verified
	// twice.
	if s.Verifier == nil || prefix == "" || !strings.HasPrefix(path, prefix) || strings.Count(raw, ".") != 2 {
		return nil, authn.ErrNoCredential
	}
	tok, err := s.Verifier.Verify(ctx, raw)
	if err != nil {
		return nil, authn.ErrNoCredential
	}
	tenant := ""
	for _, aud := range tok.Audience {
		if t := s.Tenant(aud); t != "" {
			tenant = t
			break
		}
	}
	if tenant == "" {
		return nil, authn.ErrNoCredential
	}
	// Owned from here: a refusal is final, never a fall-through to a weaker
	// provider.
	if path != prefix+tenant {
		return nil, fmt.Errorf("%w: an MCP token is good only on its own endpoint", authn.ErrUnauthorized)
	}
	return &mcpClaims{subject: tok.Subject, tenant: tenant, scope: s.Scope}, nil
}

// Challenge names the endpoint's protected-resource metadata (RFC 9728) on a
// response to a request for path, so an MCP client refused there can find
// where to sign in. It sets nothing for any other path.
func (s MCPResourceServer) Challenge(h http.Header, path string) {
	prefix := s.path()
	t, ok := strings.CutPrefix(path, prefix)
	if prefix == "" || !ok || t == "" || strings.Contains(t, "/") {
		return
	}
	origin := strings.TrimSuffix(s.Base, prefix)
	h.Set("WWW-Authenticate", `Bearer resource_metadata="`+origin+"/.well-known/oauth-protected-resource"+prefix+t+`"`)
}

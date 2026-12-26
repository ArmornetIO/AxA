package access

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/ArmornetIO/axa/authn"
)

// The ext_authz adapter: a proxy (Envoy's HTTP ext_authz filter) forwards each
// request's method, path and headers here before its upstream sees it, and
// lets the request through only on a 200. The app behind the proxy carries no
// AxA code, so what a route needs is declared in a file instead of in Go.

// ExtAuthzRoute is what one route needs.
type ExtAuthzRoute struct {
	// Match is a net/http ServeMux pattern with a method: "GET /reports/{id}".
	Match string `yaml:"match"`
	// Relation the caller must hold on Object. Empty asks only for a valid
	// credential.
	Relation string `yaml:"relation"`
	// Object is "type:id"; "{name}" in the id is Match's wildcard of that name.
	Object string `yaml:"object"`
}

// ParseExtAuthzRoutes reads the routes file: a version and a list of routes.
func ParseExtAuthzRoutes(data []byte) ([]ExtAuthzRoute, error) {
	var cfg struct {
		Version int             `yaml:"version"`
		Routes  []ExtAuthzRoute `yaml:"routes"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("access: parse routes: %w", err)
	}
	if cfg.Version != 1 {
		return nil, fmt.Errorf("access: routes version %d, want 1", cfg.Version)
	}
	return cfg.Routes, nil
}

var routeWildcard = regexp.MustCompile(`\{([^}]+)\}`)

// ExtAuthz answers 200 when p permits the request, and otherwise the status
// with the reason code as the body: 401 for no valid credential, 403 for a
// refusal, 503 when the answer could not be computed. A request that matches
// no route is refused (no_policy_for_route), so a route missing from the file
// is closed, never open.
//
// The proxy must normalise the path before asking, or this decides on one
// spelling of it and the upstream serves another.
func ExtAuthz(a authn.Authenticator, p *Pipeline, routes []ExtAuthzRoute) (http.Handler, error) {
	mux := http.NewServeMux()
	for _, rt := range routes {
		h, err := rt.handler(p)
		if err != nil {
			return nil, err
		}
		if err := register(mux, rt.Match, h); err != nil {
			return nil, err
		}
	}
	decide := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern == "" {
			writeDecision(w, p.Authorize(r.Context(), Request{
				Subject: subjectOf(r),
				Action:  Action{Method: r.Method},
				Origin:  r.RemoteAddr,
			}))
			return
		}
		mux.ServeHTTP(w, r)
	})
	// authn.Middleware puts the claims where a Grapher's groups func reads them.
	return authn.Middleware(a)(decide), nil
}

func (rt ExtAuthzRoute) handler(p *Pipeline) (http.Handler, error) {
	method, path, ok := strings.Cut(rt.Match, " ")
	if !ok || method == "" || !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("access: route %q: match must be \"METHOD /path\"", rt.Match)
	}
	typ, id, _ := strings.Cut(rt.Object, ":")
	if rt.Relation != "" && (typ == "" || id == "") {
		return nil, fmt.Errorf("access: route %q: object %q must be \"type:id\"", rt.Match, rt.Object)
	}
	// A placeholder the pattern does not bind would expand to "", and the
	// check would be made against an object nobody named.
	for _, m := range routeWildcard.FindAllStringSubmatch(id, -1) {
		if !strings.Contains(path, "{"+m[1]+"}") && !strings.Contains(path, "{"+m[1]+"...}") {
			return nil, fmt.Errorf("access: route %q: object names {%s}, which the match does not bind", rt.Match, m[1])
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		objectID := routeWildcard.ReplaceAllStringFunc(id, func(ph string) string {
			return r.PathValue(ph[1 : len(ph)-1])
		})
		writeDecision(w, p.Authorize(r.Context(), Request{
			Subject:  subjectOf(r),
			Action:   Action{Method: method, Pattern: path},
			Resource: Resource{Type: typ, ID: objectID},
			Rule:     Rule{Declared: true, Relation: rt.Relation},
			Origin:   r.RemoteAddr,
		}))
	}), nil
}

// register turns ServeMux's panic on a malformed or conflicting pattern into
// an error: the patterns come from a file an operator edits.
func register(mux *http.ServeMux, pattern string, h http.Handler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("access: route %q: %v", pattern, r)
		}
	}()
	mux.Handle(pattern, h)
	return nil
}

func subjectOf(r *http.Request) Subject {
	claims, ok := authn.FromContext(r.Context())
	if !ok {
		return Subject{}
	}
	if agent, ok := claims.(authn.AgentPrincipal); ok && agent.IsAgent() {
		return Machine(agent.AgentID(), agent.OrgID())
	}
	return Person(claims.Subject(), claims.OrgID())
}

func writeDecision(w http.ResponseWriter, d Decision) {
	status := http.StatusForbidden
	switch {
	case d.Outcome == Permit:
		status = http.StatusOK
	case d.Outcome == Unavailable:
		status = http.StatusServiceUnavailable
	case d.Reason == ReasonQuotaExhausted:
		status = http.StatusTooManyRequests
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// The reason code, as Apply writes it: a client branches on it.
	_, _ = w.Write([]byte(d.Reason))
}

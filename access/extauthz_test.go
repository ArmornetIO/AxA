package access

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa/authn"
)

type extAgent struct{ groups []string }

func (extAgent) Subject() string    { return "agent:org-1:a1" }
func (extAgent) OrgID() string      { return "org-1" }
func (a extAgent) Groups() []string { return a.groups }
func (extAgent) IsAgent() bool      { return true }
func (extAgent) AgentID() string    { return "a1" }

// extGraph holds a relation only for callers in the readers group, the way a
// checker fed by a group mapping does, and fails as transport for "down".
type extGraph struct{ asked []string }

func (g *extGraph) Check(ctx context.Context, s Subject, relation, typ, id string) error {
	g.asked = append(g.asked, s.GraphSubject().Type+":"+s.ID+" "+relation+" "+typ+":"+id)
	if id == "down" {
		return errors.New("dial tcp: refused")
	}
	claims, _ := authn.FromContext(ctx)
	for _, grp := range claims.Groups() {
		if grp == "readers" {
			return nil
		}
	}
	return ErrRelationAbsent
}

const extRoutes = `
version: 1
routes:
  - match: "GET /reports/{id}"
    relation: viewer
    object: "report:{id}"
  - match: "GET /health"
`

func TestExtAuthz(t *testing.T) {
	routes, err := ParseExtAuthzRoutes([]byte(extRoutes))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, method, path, token string
		status                    int
		body, asked               string
	}{
		{"no credential", "GET", "/reports/q3", "", 401, "unauthorized\n", ""},
		{"group holds the relation", "GET", "/reports/q3", "reader", 200, ReasonOK, "agent:a1 viewer report:q3"},
		{"relation absent", "GET", "/reports/q3", "other", 403, ReasonRelationAbsent, "agent:a1 viewer report:q3"},
		// A route the file does not name is closed, and the graph is never asked.
		{"undeclared route", "GET", "/admin", "reader", 403, ReasonNoPolicyForRoute, ""},
		{"undeclared method", "DELETE", "/reports/q3", "reader", 403, ReasonNoPolicyForRoute, ""},
		{"no relation asks only for a credential", "GET", "/health", "other", 200, ReasonOK, ""},
		// An outage must not read as a deny, or as an allow.
		{"graph down", "GET", "/reports/down", "reader", 503, ReasonGraphUnavailable, "agent:a1 viewer report:down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			graph := &extGraph{}
			auth := authn.AuthenticatorFunc(func(_ context.Context, r *http.Request) (authn.Claims, error) {
				switch authn.BearerToken(r) {
				case "reader":
					return extAgent{groups: []string{"readers"}}, nil
				case "other":
					return extAgent{}, nil
				}
				return nil, authn.ErrUnauthorized
			})
			h, err := ExtAuthz(auth, &Pipeline{Evaluators: StandardEvaluators(nil, nil, nil, nil, graph)}, routes)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Body.String() != tc.body {
				t.Errorf("got %d %q, want %d %q", w.Code, w.Body, tc.status, tc.body)
			}
			if got := strings.Join(graph.asked, "; "); got != tc.asked {
				t.Errorf("graph asked %q, want %q", got, tc.asked)
			}
		})
	}
}

// The file is an operator's: a mistake in it must stop the start, not open or
// silently close a route.
func TestExtAuthz_RefusesBadRoutes(t *testing.T) {
	for name, rt := range map[string]ExtAuthzRoute{
		"no method":            {Match: "/reports/{id}", Relation: "viewer", Object: "report:{id}"},
		"object without id":    {Match: "GET /reports/{id}", Relation: "viewer", Object: "report"},
		"unbound placeholder":  {Match: "GET /reports/{id}", Relation: "viewer", Object: "report:{name}"},
		"malformed mux syntax": {Match: "GET /reports/{", Relation: "viewer", Object: "report:x"},
	} {
		if _, err := ExtAuthz(nil, &Pipeline{}, []ExtAuthzRoute{rt}); err == nil {
			t.Errorf("%s: accepted %+v", name, rt)
		}
	}
	if _, err := ParseExtAuthzRoutes([]byte("routes: []")); err == nil {
		t.Error("a routes file with no version was accepted")
	}
}

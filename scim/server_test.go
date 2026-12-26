package scim

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa/directory"
	"github.com/ArmornetIO/axa/directory/directorytest"
)

const (
	schemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaPatch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

type scimHarness struct {
	t     *testing.T
	store *directorytest.Store
	svc   *directory.Service
	mux   *http.ServeMux
	tokA  string
	tokB  string
}

func newSCIM(t *testing.T) *scimHarness {
	t.Helper()
	store := directorytest.NewStore()
	svc, err := directory.New(directory.Config{
		Store: store, Roles: directory.Roles{"owner", "admin", "member"},
		Sealer: directorytest.Sealer{}, Connectors: directorytest.Connectors{Own: map[string][]string{"org-a": {"okta-a"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &scimHarness{t: t, store: store, svc: svc, mux: http.NewServeMux()}
	srv := &Server{Directory: svc, Base: "https://example.test/scim/v2"}
	for _, rt := range srv.Routes() {
		h.mux.Handle(rt.Method+" "+rt.Path, rt.Handler)
	}
	h.tokA, _ = svc.MintSCIMToken(context.Background(), "org-a")
	h.tokB, _ = svc.MintSCIMToken(context.Background(), "org-b")
	return h
}

func (h *scimHarness) do(tok, method, path, body string) (int, map[string]any) {
	h.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Content-Type", "application/scim+json")
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent && rec.Header().Get("Content-Type") != "application/scim+json" {
		h.t.Fatalf("%s %s: content type %q", method, path, rec.Header().Get("Content-Type"))
	}
	var out map[string]any
	raw, _ := io.ReadAll(rec.Body)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			h.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return rec.Code, out
}

func (h *scimHarness) mustCreateUser(tok, userName string) string {
	h.t.Helper()
	code, out := h.do(tok, "POST", "/Users", `{"schemas":["`+schemaUser+`"],"userName":"`+userName+`","name":{"givenName":"Dana","familyName":"Reyes"},"emails":[{"value":"`+userName+`","type":"work","primary":true}],"active":true}`)
	if code != http.StatusCreated {
		h.t.Fatalf("create user: %d %v", code, out)
	}
	return out["id"].(string)
}

func TestEveryRouteNeedsTheToken(t *testing.T) {
	h := newSCIM(t)
	_ = h.svc.RevokeSCIMToken(context.Background(), "org-b")
	srv := &Server{Directory: h.svc}
	for _, rt := range srv.Routes() {
		path := strings.ReplaceAll(rt.Path, "{id}", "x")
		for _, tok := range []string{"", "anet_scim_notarealtokenatallxxxxxxxxxx", h.tokB} {
			code, out := h.do(tok, rt.Method, path, "{}")
			if code != http.StatusUnauthorized || out["detail"] == nil {
				t.Errorf("%s %s with %q: %d", rt.Method, rt.Path, tok, code)
			}
		}
	}
}

func TestUserLifecycleAsOktaSendsIt(t *testing.T) {
	h := newSCIM(t)
	code, list := h.do(h.tokA, "GET", `/Users?filter=userName%20eq%20%22dana%40example.com%22&startIndex=1&count=100`, "")
	if code != 200 || list["totalResults"].(float64) != 0 {
		t.Fatalf("%d %v", code, list)
	}
	id := h.mustCreateUser(h.tokA, "dana@example.com")

	code, got := h.do(h.tokA, "GET", "/Users/"+id, "")
	if code != 200 || got["userName"] != "dana@example.com" || got["name"].(map[string]any)["givenName"] != "Dana" || got["active"] != true {
		t.Fatalf("GET must echo what POST sent: %d %v", code, got)
	}
	if loc := got["meta"].(map[string]any)["location"]; loc != "https://example.test/scim/v2/Users/"+id {
		t.Fatalf("location %v", loc)
	}

	code, list = h.do(h.tokA, "GET", `/Users?filter=userName+eq+%22DANA%40example.com%22`, "")
	if code != 200 || list["totalResults"].(float64) != 1 {
		t.Fatalf("userName eq is case-insensitive: %d %v", code, list)
	}

	code, _ = h.do(h.tokA, "POST", "/Users", `{"schemas":["`+schemaUser+`"],"userName":"Dana@Example.com"}`)
	if code != http.StatusConflict {
		t.Fatalf("duplicate userName: %d", code)
	}

	code, got = h.do(h.tokA, "PATCH", "/Users/"+id, `{"schemas":["`+schemaPatch+`"],"Operations":[{"op":"replace","value":{"active":false}}]}`)
	if code != 200 || got["active"] != false {
		t.Fatalf("deactivate: %d %v", code, got)
	}

	code, got = h.do(h.tokA, "PUT", "/Users/"+id, `{"schemas":["`+schemaUser+`"],"userName":"dana@example.com","name":{"givenName":"Dee"}}`)
	if code != 200 || got["active"] != true || got["name"].(map[string]any)["givenName"] != "Dee" {
		t.Fatalf("PUT with active absent means true: %d %v", code, got)
	}

	if code, _ = h.do(h.tokA, "DELETE", "/Users/"+id, ""); code != http.StatusNoContent {
		t.Fatalf("delete: %d", code)
	}
	if code, _ = h.do(h.tokA, "GET", "/Users/"+id, ""); code != http.StatusNotFound {
		t.Fatalf("deleted user: %d", code)
	}
}

func TestEntraPatchShapes(t *testing.T) {
	h := newSCIM(t)
	id := h.mustCreateUser(h.tokA, "dana@example.com")
	body := `{"schemas":["` + schemaPatch + `"],"Operations":[
		{"op":"Replace","path":"active","value":"False"},
		{"op":"Add","path":"emails[type eq \"work\"].value","value":"dana.r@example.com"},
		{"op":"Add","path":"title","value":"Engineer"},
		{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"R&D"},
		{"op":"Replace","path":"name.familyName","value":"Rey"}]}`
	code, got := h.do(h.tokA, "PATCH", "/Users/"+id, body)
	if code != 200 || got["active"] != false || got["name"].(map[string]any)["familyName"] != "Rey" {
		t.Fatalf("%d %v", code, got)
	}
	emails := got["emails"].([]any)
	if emails[0].(map[string]any)["value"] != "dana.r@example.com" {
		t.Fatalf("emails[type eq work].value: %v", emails)
	}
	if _, kept := got["title"]; kept {
		t.Fatal("attributes this server does not keep are dropped")
	}
	if code, out := h.do(h.tokA, "PATCH", "/Users/"+id, `{"schemas":["`+schemaPatch+`"],"Operations":[{"op":"remove","path":"userName"}]}`); code != 400 || out["scimType"] != "mutability" {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := h.do(h.tokA, "PATCH", "/Users/"+id, `{"Operations":[{"op":"replace","path":"active","value":true}]}`); code != 400 {
		t.Fatalf("missing PatchOp schema: %d %v", code, out)
	}
	if code, _ := h.do(h.tokA, "PATCH", "/Users/"+id, `{"schemas":["`+schemaPatch+`"],"Operations":[{"op":"replace","path":"active","value":"maybe"},{"op":"replace","path":"displayName","value":"X"}]}`); code != 400 {
		t.Fatalf("a bad op must refuse the whole PATCH: %d", code)
	}
	if _, got := h.do(h.tokA, "GET", "/Users/"+id, ""); got["displayName"] != nil {
		t.Fatal("a refused PATCH applied part of itself")
	}
}

func TestGroupsAndMembers(t *testing.T) {
	h := newSCIM(t)
	a1, a2 := h.mustCreateUser(h.tokA, "a1@example.com"), h.mustCreateUser(h.tokA, "a2@example.com")
	b1 := h.mustCreateUser(h.tokB, "b1@example.com")

	code, out := h.do(h.tokA, "POST", "/Groups", `{"schemas":["`+schemaGroup+`"],"displayName":"Eng","members":[{"value":"`+b1+`"}]}`)
	if code != 400 || out["scimType"] != "invalidValue" {
		t.Fatalf("a member from another org: %d %v", code, out)
	}
	if strings.Contains(out["detail"].(string), b1) {
		t.Fatal("errors never echo input")
	}
	code, g := h.do(h.tokA, "POST", "/Groups", `{"schemas":["`+schemaGroup+`"],"displayName":"Eng","members":[{"value":"`+a1+`"}]}`)
	if code != 201 {
		t.Fatalf("%d %v", code, g)
	}
	gid := g["id"].(string)

	patch := func(ops string) (int, map[string]any) {
		return h.do(h.tokA, "PATCH", "/Groups/"+gid, `{"schemas":["`+schemaPatch+`"],"Operations":[`+ops+`]}`)
	}
	if code, g = patch(`{"op":"add","path":"members","value":[{"value":"` + a2 + `"}]}`); code != 200 || len(g["members"].([]any)) != 2 {
		t.Fatalf("add: %d %v", code, g)
	}
	if code, g = patch(`{"op":"remove","path":"members[value eq \"` + a1 + `\"]"}`); code != 200 || len(g["members"].([]any)) != 1 {
		t.Fatalf("remove by filter: %d %v", code, g)
	}
	if code, g = patch(`{"op":"replace","value":{"id":"` + gid + `","displayName":"Engineering"}}`); code != 200 || g["displayName"] != "Engineering" {
		t.Fatalf("Entra's path-less replace: %d %v", code, g)
	}
	if code, _ = patch(`{"op":"add","path":"members","value":[{"value":"` + b1 + `"}]}`); code != 400 {
		t.Fatalf("adding another org's user: %d", code)
	}
	if code, g = patch(`{"op":"remove","path":"members"}`); code != 200 || len(g["members"].([]any)) != 0 {
		t.Fatalf("remove all: %d %v", code, g)
	}

	code, list := h.do(h.tokA, "GET", `/Groups?filter=displayName%20eq%20%22engineering%22&excludedAttributes=members`, "")
	if code != 200 || list["totalResults"].(float64) != 1 {
		t.Fatalf("%d %v", code, list)
	}
	if _, has := list["Resources"].([]any)[0].(map[string]any)["members"]; has {
		t.Fatal("excludedAttributes=members")
	}
	if code, _ = h.do(h.tokB, "GET", "/Groups/"+gid, ""); code != 404 {
		t.Fatalf("org B read org A's group: %d", code)
	}
	if code, _ = h.do(h.tokA, "DELETE", "/Groups/"+gid, ""); code != 204 {
		t.Fatalf("delete: %d", code)
	}
}

func TestOrgsNeverSeeEachOther(t *testing.T) {
	h := newSCIM(t)
	id := h.mustCreateUser(h.tokA, "dana@example.com")
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/Users/" + id, ""},
		{"PUT", "/Users/" + id, `{"schemas":["` + schemaUser + `"],"userName":"x@example.com"}`},
		{"PATCH", "/Users/" + id, `{"schemas":["` + schemaPatch + `"],"Operations":[{"op":"replace","path":"active","value":false}]}`},
		{"DELETE", "/Users/" + id, ""},
	} {
		if code, _ := h.do(h.tokB, c.method, c.path, c.body); code != http.StatusNotFound {
			t.Errorf("org B %s %s: %d", c.method, c.path, code)
		}
	}
	if _, list := h.do(h.tokB, "GET", "/Users", ""); list["totalResults"].(float64) != 0 {
		t.Fatal("org B listed org A's users")
	}
}

func TestFilters(t *testing.T) {
	h := newSCIM(t)
	h.mustCreateUser(h.tokA, "ab@example.com")
	for raw, want := range map[string]int{
		`userName eq "a\"b@example.com"`:     200,
		`USERNAME EQ "A\"B@example.com"`:     200,
		`externalId eq "00u1"`:               200,
		`userName sw "a"`:                    400,
		`userName eq "a" or userName eq "b"`: 400,
		`emails[type eq "work"]`:             400,
		`displayName eq "x"`:                 400,
		`userName eq a`:                      400,
	} {
		if code, _ := h.do(h.tokA, "GET", "/Users?filter="+url.QueryEscape(raw), ""); code != want {
			t.Errorf("%s: got %d, want %d", raw, code, want)
		}
	}
	code, out := h.do(h.tokA, "GET", `/Users?filter=userName%20sw%20%22secret-input%22`, "")
	if code != 400 || out["scimType"] != "invalidFilter" || strings.Contains(out["detail"].(string), "secret-input") {
		t.Fatalf("%d %v", code, out)
	}
}

func TestDiscovery(t *testing.T) {
	h := newSCIM(t)
	code, sp := h.do(h.tokA, "GET", "/ServiceProviderConfig", "")
	if code != 200 || sp["patch"].(map[string]any)["supported"] != true || sp["bulk"].(map[string]any)["supported"] != false {
		t.Fatalf("%d %v", code, sp)
	}
	if code, _ := h.do(h.tokA, "GET", "/Schemas/"+schemaUser, ""); code != 200 {
		t.Fatalf("schema: %d", code)
	}
	if code, rt := h.do(h.tokA, "GET", "/ResourceTypes", ""); code != 200 || rt["totalResults"].(float64) != 2 {
		t.Fatalf("resource types: %d %v", code, rt)
	}
}

func TestBodyLimit(t *testing.T) {
	h := newSCIM(t)
	big := `{"schemas":["` + schemaUser + `"],"userName":"` + strings.Repeat("a", maxBody) + `"}`
	if code, _ := h.do(h.tokA, "POST", "/Users", big); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", code)
	}
}

// Deleting the last owner is a 409 the IdP surfaces, not a success that did
// not happen.
func TestLastOwnerDeleteIsAConflict(t *testing.T) {
	h := newSCIM(t)
	h.store.SetModeDirect("org-a", directory.ModeSCIM)
	id := h.mustCreateUser(h.tokA, "dana@example.com")
	if _, err := h.svc.Join(context.Background(), directory.SignIn{OrgID: "org-a", UserID: "u1", ConnectorID: "okta-a", Email: "dana@example.com", EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	g, _ := h.svc.CreateGroup(context.Background(), "org-a", directory.GroupAttributes{DisplayName: "Owners"}, []string{id})
	_ = h.svc.SetGroupRole(context.Background(), "org-a", g.ID, "owner")

	code, out := h.do(h.tokA, "DELETE", "/Users/"+id, "")
	if code != http.StatusConflict || out["scimType"] != "mutability" {
		t.Fatalf("%d %v", code, out)
	}
	code, out = h.do(h.tokA, "PATCH", "/Users/"+id, `{"schemas":["`+schemaPatch+`"],"Operations":[{"op":"replace","path":"active","value":false}]}`)
	if code != http.StatusConflict {
		t.Fatalf("deactivate: %d %v", code, out)
	}
	if code, _ := h.do(h.tokA, "GET", "/Users/"+id, ""); code != 200 {
		t.Fatalf("the row stays: %d", code)
	}
}

// Group PATCH ops apply in order. Collapsing them by kind once kept a member
// a later op removed, and rejected a valid add as a duplicate.
func TestGroupPatchOpsApplyInOrder(t *testing.T) {
	h := newSCIM(t)
	x, y, z := h.mustCreateUser(h.tokA, "x@example.com"), h.mustCreateUser(h.tokA, "y@example.com"), h.mustCreateUser(h.tokA, "z@example.com")
	ref := func(id string) string { return `[{"value":"` + id + `"}]` }
	op := func(kind, value string) string {
		if value == "" {
			return `{"op":"` + kind + `","path":"members"}`
		}
		return `{"op":"` + kind + `","path":"members","value":` + value + `}`
	}
	for name, c := range map[string]struct {
		start []string
		ops   []string
		want  []string
	}{
		"replace then remove": {[]string{y}, []string{op("replace", ref(x)), op("remove", ref(x))}, nil},
		"add then replace":    {nil, []string{op("add", ref(y)), op("replace", ref(z))}, []string{z}},
		"replace then add":    {nil, []string{op("replace", ref(x)), op("add", ref(x)), op("add", ref(y))}, []string{x, y}},
		"remove then add":     {[]string{x}, []string{op("remove", ref(x)), op("add", ref(x))}, []string{x}},
		"add then remove":     {nil, []string{op("add", ref(x)), op("remove", ref(x))}, nil},
		"remove all then add": {[]string{x, y}, []string{op("remove", ""), op("add", ref(z))}, []string{z}},
		"duplicate add":       {nil, []string{op("add", `[{"value":"`+x+`"},{"value":"`+x+`"}]`)}, []string{x}},
		"uppercase remove":    {[]string{x}, []string{op("remove", ref(strings.ToUpper(x)))}, nil},
		"uppercase filter":    {[]string{x}, []string{`{"op":"remove","path":"members[value eq \"` + strings.ToUpper(x) + `\"]"}`}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			g, err := h.svc.CreateGroup(t.Context(), "org-a", directory.GroupAttributes{DisplayName: name}, c.start)
			if err != nil {
				t.Fatal(err)
			}
			code, out := h.do(h.tokA, "PATCH", "/Groups/"+g.ID, `{"schemas":["`+schemaPatch+`"],"Operations":[`+strings.Join(c.ops, ",")+`]}`)
			if code != 200 {
				t.Fatalf("%d %v", code, out)
			}
			got, _ := h.svc.GetGroup(t.Context(), "org-a", g.ID)
			slices.Sort(got.Members)
			want := slices.Clone(c.want)
			slices.Sort(want)
			if !slices.Equal(got.Members, want) {
				t.Fatalf("members %v, want %v", got.Members, want)
			}
		})
	}
}

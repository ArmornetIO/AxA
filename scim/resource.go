package scim

import (
	"net/http"
	"strings"
	"time"

	lib "github.com/elimity-com/scim"
	"github.com/elimity-com/scim/optional"

	"github.com/ArmornetIO/axa/directory"
)

// get reads an attribute case-insensitively: the library keys validated
// resources by canonical name, but a path-less PATCH value keeps the client's.
func get(m map[string]any, name string) (any, bool) {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return nil, false
}

func getString(m map[string]any, name string) string {
	v, _ := get(m, name)
	s, _ := v.(string)
	return s
}

func optString(s string) optional.String {
	if s == "" {
		return optional.String{}
	}
	return optional.NewString(s)
}

func meta(created, modified time.Time) lib.Meta {
	return lib.Meta{Created: &created, LastModified: &modified}
}

// listPage clamps the library's paging to the directory's.
func listPage(p lib.ListRequestParams) directory.Page {
	return directory.Page{StartIndex: max(p.StartIndex, 1), Count: min(max(p.Count, 1), directory.MaxPage)}
}

// --- users ---

type users struct{ s *Server }

// userAttrs keeps what the directory seals; every other attribute the schema
// accepted is dropped here, so it is never stored.
func userAttrs(m lib.ResourceAttributes) (directory.UserAttributes, bool) {
	a := directory.UserAttributes{
		UserName: getString(m, "userName"), ExternalID: getString(m, "externalId"), DisplayName: getString(m, "displayName"),
	}
	if n, ok := get(m, "name"); ok {
		a.Name = nameOf(n)
	}
	if e, ok := get(m, "emails"); ok {
		a.Emails = emailsOf(e)
	}
	active := true
	if v, ok := get(m, "active"); ok {
		if b, ok := v.(bool); ok {
			active = b
		}
	}
	return a, active
}

func nameOf(v any) directory.Name {
	m, _ := v.(map[string]any)
	return directory.Name{GivenName: getString(m, "givenName"), FamilyName: getString(m, "familyName"), Formatted: getString(m, "formatted")}
}

func emailsOf(v any) []directory.Email {
	list, _ := v.([]any)
	out := make([]directory.Email, 0, len(list))
	for _, e := range list {
		m, _ := e.(map[string]any)
		primary, _ := get(m, "primary")
		p, _ := primary.(bool)
		out = append(out, directory.Email{Value: getString(m, "value"), Type: getString(m, "type"), Primary: p})
	}
	return out
}

func userResource(u directory.User) lib.Resource {
	attrs := lib.ResourceAttributes{"userName": u.Attrs.UserName, "active": u.Active}
	if n := u.Attrs.Name; n != (directory.Name{}) {
		name := map[string]any{}
		for _, f := range []struct{ attr, v string }{{"givenName", n.GivenName}, {"familyName", n.FamilyName}, {"formatted", n.Formatted}} {
			if f.v != "" {
				name[f.attr] = f.v
			}
		}
		attrs["name"] = name
	}
	if u.Attrs.DisplayName != "" {
		attrs["displayName"] = u.Attrs.DisplayName
	}
	if len(u.Attrs.Emails) > 0 {
		emails := make([]map[string]any, 0, len(u.Attrs.Emails))
		for _, e := range u.Attrs.Emails {
			emails = append(emails, emailAttr(e))
		}
		attrs["emails"] = emails
	}
	return lib.Resource{ID: u.ID, ExternalID: optString(u.Attrs.ExternalID), Attributes: attrs, Meta: meta(u.Created, u.Modified)}
}

func (h users) Create(r *http.Request, in lib.ResourceAttributes) (lib.Resource, error) {
	a, active := userAttrs(in)
	u, err := h.s.Directory.CreateUser(r.Context(), org(r), active, a)
	return userResource(u), handled(r, err)
}

func (h users) Get(r *http.Request, id string) (lib.Resource, error) {
	u, err := h.s.Directory.GetUser(r.Context(), org(r), id)
	return userResource(u), handled(r, err)
}

func (h users) GetAll(r *http.Request, p lib.ListRequestParams) (lib.Page, error) {
	f, err := eqFilter(p.FilterValidator, directory.FilterUserName, directory.FilterExternalID)
	if err != nil {
		return lib.Page{}, err
	}
	found, total, err := h.s.Directory.FindUsers(r.Context(), org(r), f, listPage(p))
	if err != nil {
		return lib.Page{}, handled(r, err)
	}
	out := lib.Page{TotalResults: total, Resources: make([]lib.Resource, 0, len(found))}
	for _, u := range found {
		out.Resources = append(out.Resources, userResource(u))
	}
	return out, nil
}

// Replace treats an absent active as true, as RFC 7644 §3.5.1 asks of a PUT.
func (h users) Replace(r *http.Request, id string, in lib.ResourceAttributes) (lib.Resource, error) {
	a, active := userAttrs(in)
	u, err := h.s.Directory.ReplaceUser(r.Context(), org(r), id, active, a)
	return userResource(u), handled(r, err)
}

func (h users) Delete(r *http.Request, id string) error {
	return handled(r, h.s.Directory.DeleteUser(r.Context(), org(r), id))
}

func (h users) Patch(r *http.Request, id string, ops []lib.PatchOperation) (lib.Resource, error) {
	cur, err := h.s.Directory.GetUser(r.Context(), org(r), id)
	if err != nil {
		return lib.Resource{}, handled(r, err)
	}
	a, active, err := patchUser(cur, ops)
	if err != nil {
		return lib.Resource{}, handled(r, err)
	}
	u, err := h.s.Directory.ReplaceUser(r.Context(), org(r), id, active, a)
	return userResource(u), handled(r, err)
}

// --- groups ---

type groups struct{ s *Server }

func groupAttrs(m lib.ResourceAttributes) directory.GroupAttributes {
	return directory.GroupAttributes{DisplayName: getString(m, "displayName"), ExternalID: getString(m, "externalId")}
}

// memberIDs lowercases: ids are UUIDs we issued, and a removal that compared
// an IdP's uppercase spelling as text would quietly remove no one.
func memberIDs(v any) []string {
	list, _ := v.([]any)
	ids := make([]string, 0, len(list))
	for _, e := range list {
		m, _ := e.(map[string]any)
		ids = append(ids, strings.ToLower(getString(m, "value")))
	}
	return ids
}

// groupResource leaves members out when the IdP asks to: Okta and Entra list
// groups with excludedAttributes=members, and a big group's members are most
// of the response.
func groupResource(r *http.Request, g directory.Group) lib.Resource {
	attrs := lib.ResourceAttributes{"displayName": g.Attrs.DisplayName}
	if !excluded(r, "members") {
		members := make([]map[string]any, 0, len(g.Members))
		for _, id := range g.Members {
			members = append(members, memberAttr(id))
		}
		attrs["members"] = members
	}
	return lib.Resource{ID: g.ID, ExternalID: optString(g.Attrs.ExternalID), Attributes: attrs, Meta: meta(g.Created, g.Modified)}
}

func excluded(r *http.Request, attr string) bool {
	if r.Method != http.MethodGet {
		return false
	}
	for _, a := range strings.Split(r.URL.Query().Get("excludedAttributes"), ",") {
		if strings.EqualFold(strings.TrimSpace(a), attr) {
			return true
		}
	}
	return false
}

func (h groups) Create(r *http.Request, in lib.ResourceAttributes) (lib.Resource, error) {
	members, _ := get(in, "members")
	g, err := h.s.Directory.CreateGroup(r.Context(), org(r), groupAttrs(in), memberIDs(members))
	return groupResource(r, g), handled(r, err)
}

func (h groups) Get(r *http.Request, id string) (lib.Resource, error) {
	g, err := h.s.Directory.GetGroup(r.Context(), org(r), id)
	return groupResource(r, g), handled(r, err)
}

func (h groups) GetAll(r *http.Request, p lib.ListRequestParams) (lib.Page, error) {
	f, err := eqFilter(p.FilterValidator, directory.FilterDisplayName, directory.FilterExternalID)
	if err != nil {
		return lib.Page{}, err
	}
	found, total, err := h.s.Directory.FindGroups(r.Context(), org(r), f, listPage(p))
	if err != nil {
		return lib.Page{}, handled(r, err)
	}
	out := lib.Page{TotalResults: total, Resources: make([]lib.Resource, 0, len(found))}
	for _, g := range found {
		out.Resources = append(out.Resources, groupResource(r, g))
	}
	return out, nil
}

func (h groups) Replace(r *http.Request, id string, in lib.ResourceAttributes) (lib.Resource, error) {
	attrs := groupAttrs(in)
	members, _ := get(in, "members")
	g, err := h.s.Directory.PatchGroup(r.Context(), org(r), id, directory.GroupPatch{
		Attrs: &attrs, ReplaceMembers: true, Members: memberIDs(members),
	})
	return groupResource(r, g), handled(r, err)
}

func (h groups) Delete(r *http.Request, id string) error {
	return handled(r, h.s.Directory.DeleteGroup(r.Context(), org(r), id))
}

func (h groups) Patch(r *http.Request, id string, ops []lib.PatchOperation) (lib.Resource, error) {
	cur, err := h.s.Directory.GetGroup(r.Context(), org(r), id)
	if err != nil {
		return lib.Resource{}, handled(r, err)
	}
	gp, err := patchGroup(cur, ops)
	if err != nil {
		return lib.Resource{}, handled(r, err)
	}
	g, err := h.s.Directory.PatchGroup(r.Context(), org(r), id, gp)
	return groupResource(r, g), handled(r, err)
}

// emailAttr and memberAttr build SCIM multi-valued attribute entries. They are
// maps because the scim library walks attributes as map[string]any.
func emailAttr(e directory.Email) map[string]any {
	m := make(map[string]any, 3)
	m["value"], m["primary"] = e.Value, e.Primary
	if e.Type != "" {
		m["type"] = e.Type
	}
	return m
}

func memberAttr(id string) map[string]any {
	m := make(map[string]any, 1)
	m["value"] = id
	return m
}

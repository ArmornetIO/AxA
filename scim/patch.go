package scim

import (
	"slices"
	"strings"

	lib "github.com/elimity-com/scim"
	scimerr "github.com/elimity-com/scim/errors"
	"github.com/elimity-com/scim/schema"
	parser "github.com/scim2/filter-parser/v2"

	"github.com/ArmornetIO/axa/directory"
)

var (
	errNoTarget   = scimerr.ScimErrorNoTarget
	errMutability = scimerr.ScimErrorMutability
	errBadValue   = scimerr.ScimErrorInvalidValue
)

var schemaUser = schema.CoreUserSchema().ID

// The library parses and validates operations; applying them is ours.

// patchUser applies every operation to a copy, so a PATCH lands whole or not
// at all. Attributes the schema allows but the directory does not keep are
// dropped, as a POST's are: Entra pushes title, department and addresses by
// default.
func patchUser(u directory.User, ops []lib.PatchOperation) (directory.UserAttributes, bool, error) {
	a, active := u.Attrs, u.Active
	a.Emails = slices.Clone(a.Emails)
	for _, op := range ops {
		if op.Path == nil {
			obj, _ := op.Value.(map[string]any)
			for k, v := range obj {
				p, err := parser.ParsePath([]byte(k))
				if err != nil {
					continue // an extension schema's container: nothing kept
				}
				if err := setUser(&a, &active, p, v); err != nil {
					return a, active, err
				}
			}
			continue
		}
		var err error
		if op.Op == lib.PatchOperationRemove {
			err = removeUser(&a, *op.Path)
		} else {
			err = setUser(&a, &active, *op.Path, op.Value)
		}
		if err != nil {
			return a, active, err
		}
	}
	return a, active, nil
}

// target names a path's attribute and sub-attribute in lower case; ok is
// false for an extension schema's attribute, which the directory never keeps.
func target(p parser.Path) (attr, sub string, ok bool) {
	if uri := p.AttributePath.URI(); uri != "" && !strings.EqualFold(uri, schemaUser) {
		return "", "", false
	}
	sub = p.AttributePath.SubAttributeName()
	if sub == "" {
		sub = p.SubAttributeName()
	}
	return strings.ToLower(p.AttributePath.AttributeName), strings.ToLower(sub), true
}

func str(v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", errBadValue
	}
	return s, nil
}

func setUser(a *directory.UserAttributes, active *bool, p parser.Path, v any) error {
	attr, sub, ok := target(p)
	if !ok {
		return nil
	}
	var err error
	switch attr {
	case "active":
		b, ok := v.(bool)
		if !ok {
			return errBadValue
		}
		*active = b
	case "username":
		a.UserName, err = str(v)
	case "externalid":
		a.ExternalID, err = str(v)
	case "displayname":
		a.DisplayName, err = str(v)
	case "name":
		switch sub {
		case "":
			a.Name = nameOf(v)
		case "givenname":
			a.Name.GivenName, err = str(v)
		case "familyname":
			a.Name.FamilyName, err = str(v)
		case "formatted":
			a.Name.Formatted, err = str(v)
		}
	case "emails":
		typ, filtered := eqValue(p.ValueExpression, "type")
		if !filtered {
			a.Emails = emailsOf(v)
			break
		}
		if sub != "value" {
			return nil
		}
		val, err := str(v)
		if err != nil {
			return err
		}
		for i := range a.Emails {
			if strings.EqualFold(a.Emails[i].Type, typ) {
				a.Emails[i].Value = val
				return nil
			}
		}
		a.Emails = append(a.Emails, directory.Email{Value: val, Type: typ, Primary: len(a.Emails) == 0})
	}
	if err == nil && strings.TrimSpace(a.UserName) == "" {
		return errBadValue
	}
	return err
}

func removeUser(a *directory.UserAttributes, p parser.Path) error {
	attr, sub, ok := target(p)
	if !ok {
		return nil
	}
	switch attr {
	case "username":
		return errMutability
	case "active":
		return errNoTarget
	case "externalid":
		a.ExternalID = ""
	case "displayname":
		a.DisplayName = ""
	case "name":
		switch sub {
		case "":
			a.Name = directory.Name{}
		case "givenname":
			a.Name.GivenName = ""
		case "familyname":
			a.Name.FamilyName = ""
		case "formatted":
			a.Name.Formatted = ""
		}
	case "emails":
		if typ, ok := eqValue(p.ValueExpression, "type"); ok {
			a.Emails = slices.DeleteFunc(a.Emails, func(e directory.Email) bool { return strings.EqualFold(e.Type, typ) })
		} else {
			a.Emails = nil
		}
	}
	return nil
}

// eqValue reads `<attr> eq "<value>"`, the only value filter Okta and Entra
// put in a path.
func eqValue(e parser.Expression, attr string) (string, bool) {
	x, ok := e.(*parser.AttributeExpression)
	if !ok || x.Operator != parser.EQ || !strings.EqualFold(x.AttributePath.AttributeName, attr) {
		return "", false
	}
	s, ok := x.CompareValue.(string)
	return s, ok
}

// patchGroup turns the operations into one GroupPatch the store applies in a
// transaction. Member edits stay edits, never a read-modify-write, so two
// pushes adding different people both land.
func patchGroup(g directory.Group, ops []lib.PatchOperation) (directory.GroupPatch, error) {
	var out directory.GroupPatch
	attrs := g.Attrs
	setAttr := func(name string, v any) error {
		s, err := str(v)
		if err != nil {
			return err
		}
		if strings.EqualFold(name, "displayName") {
			if strings.TrimSpace(s) == "" {
				return errBadValue
			}
			attrs.DisplayName = s
		} else {
			attrs.ExternalID = s
		}
		out.Attrs = &attrs
		return nil
	}
	// Ops fold in order (RFC 7644 §3.5.2): a replace resets the set, and a
	// later add or remove edits whatever came before it, so "replace [x]"
	// then "remove x" leaves x out and an add after a remove puts it back.
	// Sets, not scans: one op can carry a whole large group. The service
	// dedupes what is left.
	in := func(ids []string) func(string) bool {
		set := make(map[string]bool, len(ids))
		for _, id := range ids {
			set[id] = true
		}
		return func(id string) bool { return set[id] }
	}
	add := func(ids []string) {
		out.Remove = slices.DeleteFunc(out.Remove, in(ids))
		if out.ReplaceMembers {
			out.Members = append(out.Members, ids...)
		} else {
			out.Add = append(out.Add, ids...)
		}
	}
	remove := func(ids []string) {
		drop := in(ids)
		out.Add, out.Members = slices.DeleteFunc(out.Add, drop), slices.DeleteFunc(out.Members, drop)
		if !out.ReplaceMembers {
			out.Remove = append(out.Remove, ids...)
		}
	}
	members := func(op string, v any) {
		switch op {
		case lib.PatchOperationAdd:
			add(memberIDs(v))
		case lib.PatchOperationReplace:
			out.ReplaceMembers, out.Members, out.Add, out.Remove = true, nil, nil, nil
			add(memberIDs(v))
		case lib.PatchOperationRemove:
			if v == nil {
				out.ReplaceMembers, out.Members, out.Add, out.Remove = true, nil, nil, nil
			} else {
				remove(memberIDs(v))
			}
		}
	}
	for _, op := range ops {
		if op.Path == nil {
			obj, _ := op.Value.(map[string]any)
			for k, v := range obj {
				switch strings.ToLower(k) {
				case "displayname", "externalid":
					if err := setAttr(k, v); err != nil {
						return out, err
					}
				case "members":
					members(op.Op, v)
				}
			}
			continue
		}
		name := strings.ToLower(op.Path.AttributePath.AttributeName)
		switch {
		case name == "members" && op.Path.ValueExpression != nil:
			id, ok := eqValue(op.Path.ValueExpression, "value")
			if !ok || op.Op != lib.PatchOperationRemove {
				return out, errNoTarget
			}
			remove([]string{strings.ToLower(id)})
		case name == "members":
			members(op.Op, op.Value)
		case name == "displayname" && op.Op == lib.PatchOperationRemove:
			return out, errNoTarget
		case name == "externalid" && op.Op == lib.PatchOperationRemove:
			attrs.ExternalID = ""
			out.Attrs = &attrs
		case name == "displayname" || name == "externalid":
			if err := setAttr(name, op.Value); err != nil {
				return out, err
			}
		default:
			return out, errNoTarget
		}
	}
	return out, nil
}

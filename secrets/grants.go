package secrets

import (
	"context"
	"regexp"
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// ValidName reports whether name is a legal logical secret name. Names are
// checked before lookup so a request can never carry anything else.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// Grant lets one caller subject read one secret. Both match exactly: a
// wildcard over secrets would defeat reviewing who gets what.
type Grant struct {
	Subject string
	Secret  string
}

// GrantTable is an exact-match, default-deny Grants.
type GrantTable map[Grant]struct{}

func NewGrantTable(gs ...Grant) GrantTable {
	t := make(GrantTable, len(gs))
	for _, g := range gs {
		t[g] = struct{}{}
	}
	return t
}

func (t GrantTable) Allowed(_ context.Context, c Caller, name string) error {
	if _, ok := t[Grant{Subject: c.Subject, Secret: name}]; !ok || c.Subject == "" || name == "" {
		return ErrRefused
	}
	return nil
}

package pgstore

import (
	"context"
	"testing"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/clients"
)

var _ clients.Registry = (*ClientRegistry)(nil)

func TestClientRegistry(t *testing.T) {
	f := newDirFixture(t)
	r := NewClientRegistry(f.db)
	ctx := context.Background()
	user := f.person("issuer", f.orgA, "admin")
	mine, theirs := authn.NewAgentClientID(f.orgA, "one"), authn.NewAgentClientID(f.orgB, "two")

	if err := r.Record(ctx, mine, f.orgA, user); err != nil {
		t.Fatal(err)
	}
	if err := r.Record(ctx, theirs, f.orgB, ""); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, org string
		want    bool
	}{
		{mine, f.orgA, true},
		{mine, f.orgB, false},
		{theirs, f.orgA, false},
		{authn.NewAgentClientID(f.orgA, "never-recorded"), f.orgA, false},
	} {
		if got, err := r.InOrg(ctx, tc.id, tc.org); err != nil || got != tc.want {
			t.Errorf("InOrg(%s, %s) = %v %v, want %v", tc.id, tc.org, got, err, tc.want)
		}
	}
	if got, err := r.Issuers(ctx, f.orgA); err != nil || len(got) != 1 || got[mine] != user {
		t.Errorf("Issuers(orgA) = %v %v, want only %s issued by %s", got, err, mine, user)
	}
	if got, _ := r.Issuers(ctx, f.orgB); len(got) != 1 || got[theirs] != "" {
		t.Errorf("Issuers(orgB) = %v, want %s with no issuer", got, theirs)
	}

	// An id that names one org is never recorded under another.
	if err := r.Record(ctx, mine, f.orgB, user); err == nil {
		t.Error("recorded org A's client under org B")
	}
	if in, _ := r.InOrg(ctx, mine, f.orgB); in {
		t.Error("org A's client now answers for org B")
	}

	if err := r.Forget(ctx, mine); err != nil {
		t.Fatal(err)
	}
	if in, _ := r.InOrg(ctx, mine, f.orgA); in {
		t.Error("forgotten client still registered")
	}
}

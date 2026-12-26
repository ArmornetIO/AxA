package directory_test

import (
	"bytes"
	"context"
	"errors"
	"github.com/ArmornetIO/axa/directory"
	"github.com/ArmornetIO/axa/directory/directorytest"
	"slices"
	"strings"
	"testing"
)

const org, otherOrg = "org-a", "org-b"

type harness struct {
	t       *testing.T
	store   *directorytest.Store
	svc     *directory.Service
	changes []directory.Change
	removed []directory.Removal
	failRm  error
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, store: directorytest.NewStore()}
	svc, err := directory.New(directory.Config{
		Store:  h.store,
		Roles:  directory.Roles{"owner", "admin", "member"},
		Sealer: directorytest.Sealer{},
		Connectors: directorytest.Connectors{
			Own:    map[string][]string{org: {"okta-a", "google"}, otherOrg: {"okta-b"}},
			Global: []string{"google"},
		},
		OnRemoved: func(_ context.Context, r directory.Removal) error {
			if h.failRm != nil {
				return h.failRm
			}
			h.removed = append(h.removed, r)
			return nil
		},
		OnChange: func(_ context.Context, c directory.Change) { h.changes = append(h.changes, c) },
	})
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	return h
}

func (h *harness) ctx() context.Context { return context.Background() }

// provision creates an active SCIM user and links them to person userID.
func (h *harness) provision(email, userID string) directory.User {
	h.t.Helper()
	u, err := h.svc.CreateUser(h.ctx(), org, true, directory.UserAttributes{UserName: email})
	if err != nil {
		h.t.Fatal(err)
	}
	if userID != "" {
		if _, err := h.svc.Join(h.ctx(), directory.SignIn{OrgID: org, UserID: userID, ConnectorID: "okta-a", Email: email, EmailVerified: true}); err != nil {
			h.t.Fatal(err)
		}
	}
	return u
}

func (h *harness) role(userID string) (directory.Role, bool) {
	m, ok := h.store.Members[org][userID]
	return m.Role, ok
}

func (h *harness) kinds() []directory.ChangeKind {
	var out []directory.ChangeKind
	for _, c := range h.changes {
		out = append(out, c.Kind)
	}
	return out
}

func TestNewRefusesMissingDependencies(t *testing.T) {
	if _, err := directory.New(directory.Config{Store: directorytest.NewStore(), Roles: directory.Roles{"owner"}, Connectors: directorytest.Connectors{}}); err == nil {
		t.Fatal("a nil Sealer would write names in cleartext")
	}
}

func TestStoredRowsHoldNoPlaintext(t *testing.T) {
	h := newHarness(t)
	h.provision("dana@example.com", "")
	for _, u := range h.store.UserRows {
		if bytes.Contains([]byte(u.UserNameIndex), []byte("dana")) || !bytes.HasPrefix(u.Sealed, []byte("sealed:")) {
			t.Fatalf("row leaks the address: %+v", u)
		}
	}
	got, _, err := h.svc.FindUsers(h.ctx(), org, directory.Filter{Attr: directory.FilterUserName, Value: "DANA@example.com"}, directory.Page{})
	if err != nil || len(got) != 1 || got[0].Attrs.UserName != "dana@example.com" {
		t.Fatalf("eq lookup over the index: %v %+v", err, got)
	}
	if got, _, _ := h.svc.FindUsers(h.ctx(), otherOrg, directory.Filter{Attr: directory.FilterUserName, Value: "dana@example.com"}, directory.Page{}); len(got) != 0 {
		t.Fatal("another org found the user")
	}
}

func TestDuplicateUserNameIsUniqueness(t *testing.T) {
	h := newHarness(t)
	h.provision("dana@example.com", "")
	if _, err := h.svc.CreateUser(h.ctx(), org, true, directory.UserAttributes{UserName: "Dana@Example.com"}); !errors.Is(err, directory.ErrUniqueness) {
		t.Fatalf("got %v", err)
	}
	if _, err := h.svc.CreateUser(h.ctx(), org, true, directory.UserAttributes{}); !errors.Is(err, directory.ErrInvalidValue) {
		t.Fatalf("missing userName: got %v", err)
	}
}

func TestPushesChangeNothingOutsideSCIMMode(t *testing.T) {
	h := newHarness(t)
	h.provision("dana@example.com", "u1")
	if _, ok := h.role("u1"); ok {
		t.Fatal("a token in off mode must store and change nothing")
	}
	if !h.store.UserRows["id-001"].Active || h.store.UserRows["id-001"].UserID != "u1" {
		t.Fatal("staging still links people")
	}
}

func TestEffectiveRole(t *testing.T) {
	h := newHarness(t)
	h.store.SetModeDirect(org, directory.ModeSCIM)
	u := h.provision("dana@example.com", "u1")
	if r, _ := h.role("u1"); r != "member" {
		t.Fatalf("no mapped group gives the default role, got %q", r)
	}
	admins, _ := h.svc.CreateGroup(h.ctx(), org, directory.GroupAttributes{DisplayName: "Admins"}, []string{u.ID})
	owners, _ := h.svc.CreateGroup(h.ctx(), org, directory.GroupAttributes{DisplayName: "Owners"}, []string{u.ID})
	if err := h.svc.SetGroupRole(h.ctx(), org, admins.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.SetGroupRole(h.ctx(), org, owners.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	if r, _ := h.role("u1"); r != "owner" {
		t.Fatalf("the highest mapped role wins, got %q", r)
	}
	if err := h.svc.SetGroupRole(h.ctx(), org, admins.ID, "superuser"); !errors.Is(err, directory.ErrUnknownRole) {
		t.Fatalf("got %v", err)
	}
}

func TestNoRoleRemovesAndTellsTheHost(t *testing.T) {
	h := newHarness(t)
	h.store.AddMember(org, "boss", "owner")
	h.store.SetModeDirect(org, directory.ModeSCIM)
	h.provision("dana@example.com", "u1")
	if err := h.svc.SetDefaultRole(h.ctx(), org, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.role("u1"); ok {
		t.Fatal("no mapped group and no default role must remove")
	}
	if len(h.removed) != 1 || h.removed[0].UserID != "u1" || h.removed[0].OrgID != org {
		t.Fatalf("host told %+v", h.removed)
	}
}

func TestSuspendRevokesPATsAndResumeRestores(t *testing.T) {
	h := newHarness(t)
	h.store.AddMember(org, "boss", "owner")
	h.store.SetModeDirect(org, directory.ModeSCIM)
	u := h.provision("dana@example.com", "u1")
	h.store.PATs[org+"/u1"] = 1
	h.store.Sessions[org+"/u1"] = 1
	if _, err := h.svc.ReplaceUser(h.ctx(), org, u.ID, false, u.Attrs); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.role("u1"); ok || h.store.Sessions[org+"/u1"] != 0 || h.store.PATs[org+"/u1"] != 0 {
		t.Fatal("suspension deletes the row, sessions and PATs: a PAT never checks membership")
	}
	if len(h.removed) != 0 {
		t.Fatal("suspension keeps object grants")
	}
	if _, err := h.svc.ReplaceUser(h.ctx(), org, u.ID, true, u.Attrs); err != nil {
		t.Fatal(err)
	}
	if r, _ := h.role("u1"); r != "member" {
		t.Fatalf("resume writes the row back, got %q", r)
	}
}

func TestLastOwnerIsHeld(t *testing.T) {
	h := newHarness(t)
	h.store.SetModeDirect(org, directory.ModeSCIM)
	u := h.provision("dana@example.com", "u1")
	g, _ := h.svc.CreateGroup(h.ctx(), org, directory.GroupAttributes{DisplayName: "Owners"}, []string{u.ID})
	_ = h.svc.SetGroupRole(h.ctx(), org, g.ID, "owner")
	if _, err := h.svc.PatchGroup(h.ctx(), org, g.ID, directory.GroupPatch{ReplaceMembers: true}); err != nil {
		t.Fatal(err)
	}
	if r, _ := h.role("u1"); r != "owner" {
		t.Fatalf("the last owner must be held, got %q", r)
	}
	if !slices.Contains(h.kinds(), directory.ChangeLastOwnerHeld) {
		t.Fatalf("hold not reported: %v", h.kinds())
	}
}

// The IdP is told no when it deletes or deactivates the last owner: a 2xx
// for a change that did not happen leaves the IdP and the org disagreeing,
// and a deleted SCIM row would orphan a membership nothing can take away.
func TestLastOwnerDeleteAndDeactivateAreRefused(t *testing.T) {
	h := newHarness(t)
	h.store.SetModeDirect(org, directory.ModeSCIM)
	u := h.provision("dana@example.com", "u1")
	g, _ := h.svc.CreateGroup(h.ctx(), org, directory.GroupAttributes{DisplayName: "Owners"}, []string{u.ID})
	_ = h.svc.SetGroupRole(h.ctx(), org, g.ID, "owner")

	if _, err := h.svc.ReplaceUser(h.ctx(), org, u.ID, false, u.Attrs); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("deactivate: %v", err)
	}
	if got, _ := h.svc.GetUser(h.ctx(), org, u.ID); !got.Active {
		t.Fatal("a refused deactivation must leave the row active")
	}
	if err := h.svc.DeleteUser(h.ctx(), org, u.ID); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("delete: %v", err)
	}
	if _, err := h.svc.GetUser(h.ctx(), org, u.ID); err != nil {
		t.Fatal("a refused delete must keep the SCIM row")
	}
	if r, _ := h.role("u1"); r != "owner" {
		t.Fatalf("the owner stays, got %q", r)
	}

	h.store.AddMember(org, "boss", "owner")
	if err := h.svc.DeleteUser(h.ctx(), org, u.ID); err != nil {
		t.Fatalf("with another owner the delete goes through: %v", err)
	}
}

func TestGuardHandsOverInOneBatch(t *testing.T) {
	run, held := directory.Guard("owner", []string{"a"}, []directory.MembershipChange{
		{UserID: "a", Op: directory.OpUpsert, Role: "member"},
		{UserID: "b", Op: directory.OpUpsert, Role: "owner"},
	})
	if len(held) != 0 || len(run) != 2 {
		t.Fatalf("handing top over must not be held for its order: run=%v held=%v", run, held)
	}
	_, held = directory.Guard("owner", []string{"a"}, []directory.MembershipChange{{UserID: "a", Op: directory.OpRemove}})
	if !slices.Equal(held, []string{"a"}) {
		t.Fatalf("got %v", held)
	}
}

func TestDeleteUserKeepsRowWhenHostRemovalFails(t *testing.T) {
	h := newHarness(t)
	h.store.AddMember(org, "boss", "owner")
	h.store.SetModeDirect(org, directory.ModeSCIM)
	u := h.provision("dana@example.com", "u1")
	h.failRm = errors.New("fga down")
	if err := h.svc.DeleteUser(h.ctx(), org, u.ID); err == nil {
		t.Fatal("the host's failure must reach the IdP so it retries")
	}
	if _, err := h.svc.GetUser(h.ctx(), org, u.ID); err != nil {
		t.Fatal("the row must stay so a retry finds the person")
	}
	h.failRm = nil
	h.store.AddMember(org, "u1", "member") // a retry after the row came back
	if err := h.svc.DeleteUser(h.ctx(), org, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.GetUser(h.ctx(), org, u.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatal("row survives a successful delete")
	}
}

func TestLinkingNeedsTheOrgsOwnConnectorAndAVerifiedEmail(t *testing.T) {
	for name, in := range map[string]directory.SignIn{
		"global connector":   {ConnectorID: "google", EmailVerified: true},
		"another org's":      {ConnectorID: "okta-b", EmailVerified: true},
		"unverified address": {ConnectorID: "okta-a"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.provision("dana@example.com", "")
			in.OrgID, in.UserID, in.Email = org, "u1", "dana@example.com"
			if _, err := h.svc.Join(h.ctx(), in); err != nil {
				t.Fatal(err)
			}
			if h.store.UserRows["id-001"].UserID != "" {
				t.Fatal("linked")
			}
		})
	}
}

func TestLinkedRowIsNeverRelinked(t *testing.T) {
	h := newHarness(t)
	h.provision("dana@example.com", "u1")
	if _, err := h.svc.Join(h.ctx(), directory.SignIn{OrgID: org, UserID: "u2", ConnectorID: "okta-a", Email: "dana@example.com", EmailVerified: true}); err != nil {
		t.Fatal(err)
	}
	if h.store.UserRows["id-001"].UserID != "u1" || !slices.Contains(h.kinds(), directory.ChangeLinkRefused) {
		t.Fatal("whoever claimed the row first keeps it, and the attempt is recorded")
	}
}

func TestSCIMModeJoinIsFinal(t *testing.T) {
	h := newHarness(t)
	h.store.AddMember(org, "boss", "owner")
	h.store.SetModeDirect(org, directory.ModeSCIM)
	h.store.AddMember(org, "stranger", "admin") // left by a race across the cut-over
	res, err := h.svc.Join(h.ctx(), directory.SignIn{OrgID: org, UserID: "stranger", ConnectorID: "okta-a", Email: "x@example.com", EmailVerified: true})
	if err != nil || !res.Managed || res.Role != "" {
		t.Fatalf("an unprovisioned person gets an org-less session: %+v %v", res, err)
	}
	if _, ok := h.role("stranger"); ok {
		t.Fatal("an unprovisioned person's stale row must go at sign-in")
	}
	h.provision("dana@example.com", "")
	res, _ = h.svc.Join(h.ctx(), directory.SignIn{OrgID: org, UserID: "u1", ConnectorID: "okta-a", Email: "dana@example.com", EmailVerified: true})
	if !res.Managed || res.Role != "member" {
		t.Fatalf("got %+v", res)
	}
	if res, _ := h.svc.Join(h.ctx(), directory.SignIn{OrgID: otherOrg, UserID: "u1"}); res.Managed {
		t.Fatal("an org in off mode keeps its normal join")
	}
}

func TestCutover(t *testing.T) {
	h := newHarness(t)
	h.store.AddMember(org, "owner1", "owner")
	h.store.AddMember(org, "stale", "member")
	h.store.Invites[org] = 2
	h.provision("owner@example.com", "owner1")
	h.provision("new@example.com", "fresh")
	og, _ := h.svc.CreateGroup(h.ctx(), org, directory.GroupAttributes{DisplayName: "Owners"}, []string{"id-001"})
	_ = h.svc.SetGroupRole(h.ctx(), org, og.ID, "owner")

	p, err := h.svc.Preview(h.ctx(), org, directory.ModeSCIM, "owner1")
	if err != nil {
		t.Fatal(err)
	}
	if p.Refused != "" || len(p.Keeps) != 1 || len(p.Gains) != 1 || len(p.Removes) != 1 || p.Removes[0].UserID != "stale" {
		t.Fatalf("preview: %+v", p)
	}
	if err := h.svc.SetMode(h.ctx(), org, directory.ModeSCIM, "not-the-hash", "owner1"); !errors.Is(err, directory.ErrStalePreview) {
		t.Fatalf("got %v", err)
	}
	if err := h.svc.SetMode(h.ctx(), org, directory.ModeSCIM, p.Hash, "owner1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.role("stale"); ok {
		t.Fatal("an unlinked person must be removed")
	}
	if r, _ := h.role("fresh"); r != "member" {
		t.Fatal("a linked person gains their role")
	}
	if h.store.Members[org]["owner1"].Source != directory.SourceSCIM || h.store.Invites[org] != 0 {
		t.Fatal("kept rows become scim and open invites are revoked")
	}
	if len(h.removed) != 1 || h.removed[0].UserID != "stale" {
		t.Fatalf("host told %+v", h.removed)
	}

	back, _ := h.svc.Preview(h.ctx(), org, directory.ModeOff, "owner1")
	if err := h.svc.SetMode(h.ctx(), org, directory.ModeOff, back.Hash, "owner1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.role("fresh"); !ok || h.store.Members[org]["fresh"].Source != directory.SourceLocal {
		t.Fatal("returning to off keeps rows as local")
	}
}

func TestCutoverRefusals(t *testing.T) {
	h := newHarness(t)
	h.store.AddMember(org, "owner1", "owner")
	h.provision("owner@example.com", "owner1")
	p, _ := h.svc.Preview(h.ctx(), org, directory.ModeSCIM, "owner1")
	if p.Refused != directory.RefusedNoOwner {
		t.Fatalf("nobody would be owner: %+v", p)
	}
	if err := h.svc.SetMode(h.ctx(), org, directory.ModeSCIM, p.Hash, "owner1"); !errors.Is(err, directory.ErrRefused) {
		t.Fatalf("got %v", err)
	}

	h.provision("other@example.com", "owner2")
	og, _ := h.svc.CreateGroup(h.ctx(), org, directory.GroupAttributes{DisplayName: "Owners"}, []string{"id-002"})
	_ = h.svc.SetGroupRole(h.ctx(), org, og.ID, "owner")
	if p, _ := h.svc.Preview(h.ctx(), org, directory.ModeSCIM, "owner1"); p.Refused != directory.RefusedRemovesCaller {
		t.Fatalf("the caller would lose owner: %+v", p)
	}
	if _, err := h.svc.Preview(h.ctx(), org, directory.ModeClaims, "owner1"); !errors.Is(err, directory.ErrBadTransition) {
		t.Fatalf("claims is not open yet: %v", err)
	}
}

func TestSCIMToken(t *testing.T) {
	h := newHarness(t)
	tok, err := h.svc.MintSCIMToken(h.ctx(), org)
	if err != nil || !strings.HasPrefix(tok, "anet_scim_") {
		t.Fatalf("%q %v", tok, err)
	}
	if got, err := h.svc.AuthenticateSCIM(h.ctx(), tok); err != nil || got != org {
		t.Fatalf("%q %v", got, err)
	}
	next, _ := h.svc.MintSCIMToken(h.ctx(), org)
	if _, err := h.svc.AuthenticateSCIM(h.ctx(), tok); !errors.Is(err, directory.ErrUnauthorized) {
		t.Fatal("minting must revoke the live token")
	}
	_ = h.svc.RevokeSCIMToken(h.ctx(), org)
	for _, bad := range []string{next, "anet_user_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ""} {
		if _, err := h.svc.AuthenticateSCIM(h.ctx(), bad); !errors.Is(err, directory.ErrUnauthorized) {
			t.Fatalf("%q authenticated", bad)
		}
	}
}

func TestChangesCarryNoAddress(t *testing.T) {
	h := newHarness(t)
	h.store.SetModeDirect(org, directory.ModeSCIM)
	h.provision("dana@example.com", "u1")
	for _, c := range h.changes {
		if strings.Contains(c.UserID+c.OrgID+string(c.Kind), "dana") {
			t.Fatalf("change leaks the address: %+v", c)
		}
	}
	if !slices.Contains(h.kinds(), directory.ChangeMemberAdded) {
		t.Fatalf("got %v", h.kinds())
	}
}

// An admin's removal by hand ends everything in the org, in any mode, and
// says when it did nothing rather than answering success.
func TestRemoveByHand(t *testing.T) {
	h := newHarness(t)
	h.store.AddMember(org, "boss", "owner")
	h.store.AddMember(org, "u1", "member")
	h.store.AddMember(otherOrg, "u1", "member")

	if err := h.svc.Remove(h.ctx(), org, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.role("u1"); ok || h.store.Sessions[org+"/u1"] != 0 || h.store.PATs[org+"/u1"] != 0 {
		t.Fatal("removal drops the row, the org's sessions and its PATs")
	}
	if h.store.Members[otherOrg]["u1"].Role != "member" || h.store.PATs[otherOrg+"/u1"] != 1 {
		t.Fatal("removal from one org touched another")
	}
	if len(h.removed) != 1 || h.removed[0].OrgID != org {
		t.Fatalf("host grants: %+v", h.removed)
	}
	if err := h.svc.Remove(h.ctx(), org, "u1"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("removing a non-member: %v", err)
	}
	if err := h.svc.Remove(h.ctx(), org, "boss"); !errors.Is(err, directory.ErrLastOwner) {
		t.Fatalf("removing the last owner: %v", err)
	}
	if r, _ := h.role("boss"); r != "owner" {
		t.Fatal("the last owner was removed")
	}
}

func TestRemoveByHandReportsHostFailure(t *testing.T) {
	h := newHarness(t)
	h.store.AddMember(org, "boss", "owner")
	h.store.AddMember(org, "u1", "member")
	h.failRm = errors.New("fga down")
	if err := h.svc.Remove(h.ctx(), org, "u1"); err == nil {
		t.Fatal("a failed grant revocation must reach the admin")
	}
}

// An owner may set the default role before the IdP has pushed anything.
func TestDefaultRoleBeforeAnyPush(t *testing.T) {
	h := newHarness(t)
	if err := h.svc.SetDefaultRole(h.ctx(), org, "admin"); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.svc.Settings(h.ctx(), org); st.DefaultRole != "admin" {
		t.Fatalf("got %q", st.DefaultRole)
	}
}

// A preview commits only what it showed: a push or a hand edit between the
// two refuses the commit, so an owner never approves one plan and lands
// another.
func TestCommitRefusesAPreviewThatMoved(t *testing.T) {
	for name, move := range map[string]func(h *harness){
		"member added by hand": func(h *harness) { h.store.AddMember(org, "late", "admin") },
		"role changed by hand": func(h *harness) { h.store.AddMember(org, "stale", "admin") },
		"group role remapped": func(h *harness) {
			g, _ := h.svc.CreateGroup(h.ctx(), org, directory.GroupAttributes{DisplayName: "Admins"}, []string{"id-002"})
			_ = h.svc.SetGroupRole(h.ctx(), org, g.ID, "admin")
		},
		"default role changed": func(h *harness) { _ = h.svc.SetDefaultRole(h.ctx(), org, "admin") },
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.store.AddMember(org, "owner1", "owner")
			h.store.AddMember(org, "stale", "member")
			h.provision("owner@example.com", "owner1")
			h.provision("new@example.com", "fresh")
			og, _ := h.svc.CreateGroup(h.ctx(), org, directory.GroupAttributes{DisplayName: "Owners"}, []string{"id-001"})
			_ = h.svc.SetGroupRole(h.ctx(), org, og.ID, "owner")
			p, err := h.svc.Preview(h.ctx(), org, directory.ModeSCIM, "owner1")
			if err != nil {
				t.Fatal(err)
			}
			move(h)
			if err := h.svc.SetMode(h.ctx(), org, directory.ModeSCIM, p.Hash, "owner1"); !errors.Is(err, directory.ErrStalePreview) {
				t.Fatalf("got %v", err)
			}
			if st, _ := h.svc.Settings(h.ctx(), org); st.Mode != directory.ModeOff {
				t.Fatal("a refused commit changed the mode")
			}
		})
	}
}

package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"slices"
	"testing"

	_ "github.com/lib/pq"

	"github.com/ArmornetIO/axa/directory"
)

// openTestDB needs AXA_PG_URL pointing at a database with Schema() applied,
// and skips without it, as the LDAP tests do with DEX_LDAP_HOST.
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	url := os.Getenv("AXA_PG_URL")
	if url == "" {
		t.Skip("AXA_PG_URL not set")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

type dirFixture struct {
	t     *testing.T
	db    *sql.DB
	s     *DirectoryStore
	orgA  string
	orgB  string
	users map[string]string // label → users.id
}

func newDirFixture(t *testing.T) *dirFixture {
	db := openTestDB(t)
	f := &dirFixture{t: t, db: db, s: NewDirectoryStore(db), users: map[string]string{}}
	f.orgA, f.orgB = f.org(), f.org()
	return f
}

func (f *dirFixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.db.Exec(q, args...); err != nil {
		f.t.Fatalf("%s: %v", q, err)
	}
}

func (f *dirFixture) org() string {
	var id string
	if err := f.db.QueryRow(`INSERT INTO organizations (id, name, slug) SELECT x, 'Test', x FROM (SELECT gen_random_uuid()::text AS x) s RETURNING id`).Scan(&id); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { f.db.Exec(`DELETE FROM organizations WHERE id = $1`, id) })
	return id
}

// person makes a user with a membership, a session and a PAT in org.
func (f *dirFixture) person(label, org string, role directory.Role) string {
	var id string
	if err := f.db.QueryRow(`INSERT INTO users (subject) VALUES ('sub-' || gen_random_uuid()) RETURNING id`).Scan(&id); err != nil {
		f.t.Fatal(err)
	}
	f.users[label] = id
	f.t.Cleanup(func() { f.db.Exec(`DELETE FROM users WHERE id = $1`, id) })
	if role != "" {
		f.exec(`INSERT INTO organization_users (org_id, user_id, role) VALUES ($1, $2, $3)`, org, id, string(role))
	}
	f.exec(`INSERT INTO sessions (subject, org_id, expires_at) SELECT subject, $2, now() + interval '1 hour' FROM users WHERE id = $1`, id, org)
	f.exec(`INSERT INTO personal_access_tokens (id, user_id, org_id, name, prefix, token_hash, created_at) VALUES (gen_random_uuid()::text, $1, $2, 'cli', 'p', 'h', now())`, id, org)
	f.t.Cleanup(func() { f.db.Exec(`DELETE FROM personal_access_tokens WHERE user_id = $1`, id) })
	return id
}

func (f *dirFixture) count(q string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRow(q, args...).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *dirFixture) scimUser(org, index string) directory.StoredUser {
	f.t.Helper()
	u, err := f.s.CreateUser(context.Background(), directory.StoredUser{OrgID: org, UserNameIndex: index, Active: true, Sealed: []byte("sealed")})
	if err != nil {
		f.t.Fatal(err)
	}
	return u
}

func TestDirectoryStoreBindsEveryHopToTheOrg(t *testing.T) {
	f := newDirFixture(t)
	ctx := context.Background()
	if _, err := f.s.IndexKey(ctx, f.orgA, []byte("key-a")); err != nil {
		t.Fatal(err)
	}
	if k, _ := f.s.IndexKey(ctx, f.orgA, []byte("other")); string(k) != "key-a" {
		t.Fatalf("second writer must get the first key, got %q", k)
	}
	a := f.scimUser(f.orgA, "idx-a")
	b := f.scimUser(f.orgB, "idx-b")

	if _, err := f.s.User(ctx, f.orgB, a.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("org B read org A's user: %v", err)
	}
	if _, err := f.s.User(ctx, f.orgA, "not-a-uuid"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("a malformed id is not found, not a 500: %v", err)
	}
	a.OrgID = f.orgB
	if _, err := f.s.UpdateUser(ctx, a); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("org B updated org A's user: %v", err)
	}
	if err := f.s.DeleteUser(ctx, f.orgB, a.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("org B deleted org A's user: %v", err)
	}
	if _, err := f.s.CreateUser(ctx, directory.StoredUser{OrgID: f.orgA, UserNameIndex: "idx-a", Sealed: []byte("s")}); !errors.Is(err, directory.ErrUniqueness) {
		t.Fatalf("duplicate userName: %v", err)
	}
	if _, err := f.s.CreateGroup(ctx, directory.StoredGroup{OrgID: f.orgA, DisplayNameIndex: "g", Sealed: []byte("s"), Members: []string{b.ID}}); !errors.Is(err, directory.ErrInvalidValue) {
		t.Fatalf("a member from another org: %v", err)
	}
	if n := f.count(`SELECT count(*) FROM scim_groups WHERE org_id = $1`, f.orgA); n != 0 {
		t.Fatal("a refused group must write nothing")
	}
	g, err := f.s.CreateGroup(ctx, directory.StoredGroup{OrgID: f.orgA, DisplayNameIndex: "g", Sealed: []byte("s"), Members: []string{a.ID}})
	if err != nil || !slices.Equal(g.Members, []string{a.ID}) {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := f.s.UpdateGroup(ctx, f.orgB, g.ID, directory.GroupUpdate{Add: []string{b.ID}}); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("org B patched org A's group: %v", err)
	}
	if _, err := f.s.UpdateGroup(ctx, f.orgA, g.ID, directory.GroupUpdate{Add: []string{b.ID}}); !errors.Is(err, directory.ErrInvalidValue) {
		t.Fatalf("adding org B's user to org A's group: %v", err)
	}
	if err := f.s.SetGroupRole(ctx, f.orgB, g.ID, "owner"); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("org B mapped org A's group: %v", err)
	}
	got, total, err := f.s.Users(ctx, f.orgA, directory.IndexQuery{Col: directory.IndexUserName, Value: "idx-b"}, directory.Page{StartIndex: 1, Count: 10})
	if err != nil || len(got) != 0 || total != 0 {
		t.Fatalf("index lookup crossed orgs: %v %d %v", got, total, err)
	}
}

func TestDirectoryStoreTokens(t *testing.T) {
	f := newDirFixture(t)
	ctx := context.Background()
	if err := f.s.PutToken(ctx, f.orgA, "anet_scim_aaaa", "h1"); err != nil {
		t.Fatal(err)
	}
	if err := f.s.PutToken(ctx, f.orgA, "anet_scim_bbbb", "h2"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.s.TokensByPrefix(ctx, "anet_scim_aaaa"); len(got) != 0 {
		t.Fatal("minting must revoke the live token")
	}
	got, _ := f.s.TokensByPrefix(ctx, "anet_scim_bbbb")
	if len(got) != 1 || got[0].OrgID != f.orgA {
		t.Fatalf("%+v", got)
	}
	if st, _ := f.s.TokenStatus(ctx, f.orgA); !st.Active {
		t.Fatal("status")
	}
	_ = f.s.RevokeToken(ctx, f.orgA)
	if st, _ := f.s.TokenStatus(ctx, f.orgA); st.Active {
		t.Fatal("revoked token still active")
	}
}

func TestDirectoryStoreLinkAndInputs(t *testing.T) {
	f := newDirFixture(t)
	ctx := context.Background()
	p1, p2 := f.person("p1", f.orgA, ""), f.person("p2", f.orgA, "")
	u := f.scimUser(f.orgA, "idx-1")
	other := f.scimUser(f.orgA, "idx-2")
	if ok, err := f.s.LinkUser(ctx, f.orgA, u.ID, p1); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	if ok, _ := f.s.LinkUser(ctx, f.orgA, u.ID, p2); ok {
		t.Fatal("a linked row must never be relinked")
	}
	if _, err := f.s.LinkUser(ctx, f.orgA, other.ID, p1); !errors.Is(err, directory.ErrUniqueness) {
		t.Fatalf("one person, one SCIM user per org: %v", err)
	}
	g, _ := f.s.CreateGroup(ctx, directory.StoredGroup{OrgID: f.orgA, DisplayNameIndex: "admins", Sealed: []byte("s"), Members: []string{u.ID}})
	_ = f.s.SetGroupRole(ctx, f.orgA, g.ID, "admin")
	ins, err := f.s.Inputs(ctx, f.orgA, nil)
	if err != nil || len(ins) != 1 || ins[0].UserID != p1 || !slices.Equal(ins[0].GroupRoles, []directory.Role{"admin"}) {
		t.Fatalf("%+v %v", ins, err)
	}
	if by, err := f.s.UserByPerson(ctx, f.orgA, p1); err != nil || by.ID != u.ID {
		t.Fatalf("%+v %v", by, err)
	}
}

func TestDirectoryStoreApply(t *testing.T) {
	f := newDirFixture(t)
	ctx := context.Background()
	owner := f.person("owner", f.orgA, "owner")
	m := f.person("m", f.orgA, "member")
	elsewhere := f.person("elsewhere", f.orgB, "member")
	f.exec(`INSERT INTO organization_users (org_id, user_id, role) VALUES ($1, $2, 'member')`, f.orgB, m)
	f.exec(`INSERT INTO sessions (subject, org_id, expires_at) SELECT subject, $2, now() + interval '1 hour' FROM users WHERE id = $1`, m, f.orgB)

	res, err := f.s.Apply(ctx, f.orgA, "owner", []directory.MembershipChange{
		{UserID: owner, Op: directory.OpRemove},
		{UserID: m, Op: directory.OpRemove},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Held, []string{owner}) || len(res.Applied) != 1 || res.Applied[0].Subject == "" {
		t.Fatalf("%+v", res)
	}
	if f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND user_id = $2`, f.orgA, owner) != 1 {
		t.Fatal("the last owner must be held")
	}
	if f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND user_id = $2`, f.orgA, m) != 0 ||
		f.count(`SELECT count(*) FROM sessions s JOIN users u ON u.subject = s.subject WHERE u.id = $1 AND s.org_id = $2`, m, f.orgA) != 0 ||
		f.count(`SELECT count(*) FROM personal_access_tokens WHERE user_id = $1 AND org_id = $2 AND revoked_at IS NULL`, m, f.orgA) != 0 {
		t.Fatal("removal must end the row, the org's sessions and PATs")
	}
	if f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND user_id = $2`, f.orgB, m) != 1 ||
		f.count(`SELECT count(*) FROM sessions s JOIN users u ON u.subject = s.subject WHERE u.id = $1 AND s.org_id = $2`, m, f.orgB) != 1 {
		t.Fatal("removal in org A touched org B")
	}

	res, err = f.s.Apply(ctx, f.orgA, "owner", []directory.MembershipChange{
		{UserID: elsewhere, Op: directory.OpUpsert, Role: "admin"},
		{UserID: elsewhere, Op: directory.OpUpsert, Role: "admin"},
	})
	if err != nil || len(res.Applied) != 1 || res.Applied[0].From != "" {
		t.Fatalf("a repeat upsert is a no-op: %+v %v", res, err)
	}
	if f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND user_id = $2 AND source = 'scim'`, f.orgA, elsewhere) != 1 {
		t.Fatal("directory rows are source scim")
	}
}

func TestDirectoryStoreSetMode(t *testing.T) {
	f := newDirFixture(t)
	ctx := context.Background()
	owner := f.person("owner", f.orgA, "owner")
	stale := f.person("stale", f.orgA, "member")
	if _, err := f.s.IndexKey(ctx, f.orgA, []byte("k")); err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO org_invites (org_id, kind_id, binding, role, token, expires_at)
SELECT $1, id, 'x@example.com', 'member', gen_random_uuid()::text, now() + interval '1 day' FROM invite_kinds LIMIT 1`, f.orgA)

	if _, err := f.s.SetMode(ctx, f.orgA, directory.ModeSCIM, directory.ModeOff, "owner", nil); !errors.Is(err, directory.ErrStalePreview) {
		t.Fatalf("from must match: %v", err)
	}
	if _, err := f.s.SetMode(ctx, f.orgA, directory.ModeOff, directory.ModeSCIM, "owner", []directory.MembershipChange{{UserID: stale, Op: directory.OpRemove}}); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.s.Settings(ctx, f.orgA); st.Mode != directory.ModeSCIM {
		t.Fatalf("%+v", st)
	}
	if f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND user_id = $2 AND source = 'scim'`, f.orgA, owner) != 1 ||
		f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND user_id = $2`, f.orgA, stale) != 0 ||
		f.count(`SELECT count(*) FROM org_invites WHERE org_id = $1 AND revoked_at IS NULL`, f.orgA) != 0 {
		t.Fatal("cut-over: kept rows scim, removes gone, invites revoked")
	}
	if _, err := f.s.SetMode(ctx, f.orgA, directory.ModeSCIM, directory.ModeOff, "owner", nil); err != nil {
		t.Fatal(err)
	}
	if f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND source = 'local'`, f.orgA) != 1 {
		t.Fatal("back to off: rows become local")
	}
}

// An admin's role edit changes the role and nothing else: it adds nobody,
// leaves the row's source alone, and is held for the last owner.
func TestSetRoleByHand(t *testing.T) {
	f := newDirFixture(t)
	org := f.org()
	owner := f.person("owner", org, "owner")
	member := f.person("member", org, "member")
	stranger := f.person("stranger", f.org(), "member")
	s := NewDirectoryStore(f.db)
	ctx := context.Background()
	set := func(user string, role directory.Role) directory.ApplyResult {
		t.Helper()
		res, err := s.Apply(ctx, org, "owner", []directory.MembershipChange{{UserID: user, Op: directory.OpSetRole, Role: role}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := set(member, "admin"); len(res.Applied) != 1 ||
		f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND user_id = $2 AND role = 'admin' AND source = 'local'`, org, member) != 1 {
		t.Fatalf("set role: %+v", res)
	}
	if res := set(stranger, "admin"); len(res.Applied) != 0 ||
		f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND user_id = $2`, org, stranger) != 0 {
		t.Fatalf("a role edit added a member: %+v", res)
	}
	if res := set(owner, "member"); len(res.Held) != 1 ||
		f.count(`SELECT count(*) FROM organization_users WHERE org_id = $1 AND role = 'owner'`, org) != 1 {
		t.Fatalf("the last owner was demoted: %+v", res)
	}

	members, err := NewUserStore(f.db).ListMembers(ctx, org)
	if err != nil || len(members) != 2 || members[0].UserID != owner || members[0].LastSeenAt == nil {
		t.Fatalf("ListMembers = %+v, %v", members, err)
	}
}

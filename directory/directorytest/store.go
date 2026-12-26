// Package directorytest is an in-memory directory.Store for tests, bound to
// org like the SQL so a test can trust its refusals.
package directorytest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/ArmornetIO/axa/directory"
	"slices"
	"sync"
	"time"
)

// Sealer is reversible, not encryption: tests check what reaches the store.
type Sealer struct{}

func (Sealer) Seal(p []byte) ([]byte, error) { return append([]byte("sealed:"), p...), nil }
func (Sealer) Open(s []byte) ([]byte, error) {
	if !bytes.HasPrefix(s, []byte("sealed:")) {
		return nil, errors.New("not sealed")
	}
	return s[len("sealed:"):], nil
}

type Connectors struct {
	Own    map[string][]string
	Global []string
}

func (f Connectors) ListConnectorIDs(_ context.Context, orgID string) ([]string, error) {
	return f.Own[orgID], nil
}
func (f Connectors) IsGlobalConnector(_ context.Context, id string) (bool, error) {
	return slices.Contains(f.Global, id), nil
}

type Member struct {
	Role   directory.Role
	Source directory.Source
}

type token struct {
	directory.StoredToken
	prefix  string
	revoked bool
}

// Store mirrors pgstore's contract in memory, org-bound like the SQL.
type Store struct {
	mu        sync.Mutex
	keys      map[string][]byte
	settings  map[string]directory.StoredSettings
	tokens    []*token
	UserRows  map[string]*directory.StoredUser
	GroupRows map[string]*directory.StoredGroup
	Members   map[string]map[string]Member // org → user → row
	Sessions  map[string]int               // org/user → live sessions
	PATs      map[string]int
	Invites   map[string]int
	seq       int
}

var _ directory.Store = (*Store)(nil)

func NewStore() *Store {
	return &Store{
		keys: map[string][]byte{}, settings: map[string]directory.StoredSettings{},
		UserRows: map[string]*directory.StoredUser{}, GroupRows: map[string]*directory.StoredGroup{},
		Members: map[string]map[string]Member{}, Sessions: map[string]int{},
		PATs: map[string]int{}, Invites: map[string]int{},
	}
}

func (f *Store) id() string { f.seq++; return fmt.Sprintf("id-%03d", f.seq) }

func (f *Store) IndexKey(_ context.Context, orgID string, offer []byte) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if k, ok := f.keys[orgID]; ok {
		return k, nil
	}
	f.keys[orgID] = offer
	return offer, nil
}

func (f *Store) Settings(_ context.Context, orgID string) (directory.StoredSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.settings[orgID]; ok {
		return s, nil
	}
	return directory.StoredSettings{Mode: directory.ModeOff}, nil
}

func (f *Store) SetModeDirect(orgID string, m directory.Mode) {
	s, _ := f.Settings(context.Background(), orgID)
	s.Mode = m
	f.settings[orgID] = s
}

// SetDefaultRole and SetMode update the org's row as pgstore does, so they
// fail on an org whose row (made by IndexKey) does not exist yet.
func (f *Store) SetDefaultRole(_ context.Context, orgID string, r directory.Role) error {
	if _, ok := f.keys[orgID]; !ok {
		return directory.ErrNotFound
	}
	s, _ := f.Settings(context.Background(), orgID)
	s.DefaultRole = &r
	f.settings[orgID] = s
	return nil
}

func (f *Store) Counts(_ context.Context, orgID string) (directory.Counts, error) {
	var c directory.Counts
	for _, u := range f.UserRows {
		if u.OrgID == orgID {
			c.Users++
			if u.UserID != "" {
				c.Linked++
			}
		}
	}
	for _, g := range f.GroupRows {
		if g.OrgID == orgID {
			c.Groups++
		}
	}
	return c, nil
}

func (f *Store) PutToken(_ context.Context, orgID, prefix, hash string) error {
	for _, t := range f.tokens {
		if t.OrgID == orgID {
			t.revoked = true
		}
	}
	f.tokens = append(f.tokens, &token{StoredToken: directory.StoredToken{ID: f.id(), OrgID: orgID, Hash: hash}, prefix: prefix})
	return nil
}

func (f *Store) RevokeToken(_ context.Context, orgID string) error {
	for _, t := range f.tokens {
		if t.OrgID == orgID {
			t.revoked = true
		}
	}
	return nil
}

func (f *Store) TokenStatus(_ context.Context, orgID string) (directory.TokenStatus, error) {
	for _, t := range f.tokens {
		if t.OrgID == orgID && !t.revoked {
			return directory.TokenStatus{Active: true}, nil
		}
	}
	return directory.TokenStatus{}, nil
}

func (f *Store) TokensByPrefix(_ context.Context, prefix string) ([]directory.StoredToken, error) {
	var out []directory.StoredToken
	for _, t := range f.tokens {
		if t.prefix == prefix && !t.revoked {
			out = append(out, t.StoredToken)
		}
	}
	return out, nil
}

func (f *Store) TouchToken(context.Context, string) error { return nil }

func (f *Store) CreateUser(_ context.Context, u directory.StoredUser) (directory.StoredUser, error) {
	for _, o := range f.UserRows {
		if o.OrgID == u.OrgID && o.UserNameIndex == u.UserNameIndex {
			return directory.StoredUser{}, directory.ErrUniqueness
		}
	}
	u.ID, u.Created, u.Modified = f.id(), time.Now(), time.Now()
	f.UserRows[u.ID] = &u
	return u, nil
}

func (f *Store) User(_ context.Context, orgID, id string) (directory.StoredUser, error) {
	if u, ok := f.UserRows[id]; ok && u.OrgID == orgID {
		return *u, nil
	}
	return directory.StoredUser{}, directory.ErrNotFound
}

func (f *Store) UserByPerson(_ context.Context, orgID, userID string) (directory.StoredUser, error) {
	for _, u := range f.UserRows {
		if u.OrgID == orgID && u.UserID == userID {
			return *u, nil
		}
	}
	return directory.StoredUser{}, directory.ErrNotFound
}

func (f *Store) Users(_ context.Context, orgID string, q directory.IndexQuery, _ directory.Page) ([]directory.StoredUser, int, error) {
	var out []directory.StoredUser
	for _, u := range f.UserRows {
		if u.OrgID != orgID {
			continue
		}
		if (q.Col == directory.IndexUserName && u.UserNameIndex != q.Value) || (q.Col == directory.IndexExternalID && u.ExternalIDIndex != q.Value) {
			continue
		}
		out = append(out, *u)
	}
	return out, len(out), nil
}

func (f *Store) UpdateUser(_ context.Context, u directory.StoredUser) (directory.StoredUser, error) {
	cur, ok := f.UserRows[u.ID]
	if !ok || cur.OrgID != u.OrgID {
		return directory.StoredUser{}, directory.ErrNotFound
	}
	u.Created, u.Modified = cur.Created, time.Now()
	f.UserRows[u.ID] = &u
	return u, nil
}

func (f *Store) DeleteUser(_ context.Context, orgID, id string) error {
	if u, ok := f.UserRows[id]; ok && u.OrgID == orgID {
		delete(f.UserRows, id)
		for _, g := range f.GroupRows {
			g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return m == id })
		}
		return nil
	}
	return directory.ErrNotFound
}

func (f *Store) LinkUser(_ context.Context, orgID, id, userID string) (bool, error) {
	u, ok := f.UserRows[id]
	if !ok || u.OrgID != orgID {
		return false, directory.ErrNotFound
	}
	if u.UserID != "" {
		return false, nil
	}
	u.UserID = userID
	return true, nil
}

func (f *Store) inOrg(orgID string, ids []string) bool {
	for _, id := range ids {
		if u, ok := f.UserRows[id]; !ok || u.OrgID != orgID {
			return false
		}
	}
	return true
}

func (f *Store) CreateGroup(_ context.Context, g directory.StoredGroup) (directory.StoredGroup, error) {
	for _, o := range f.GroupRows {
		if o.OrgID == g.OrgID && o.DisplayNameIndex == g.DisplayNameIndex {
			return directory.StoredGroup{}, directory.ErrUniqueness
		}
	}
	if !f.inOrg(g.OrgID, g.Members) {
		return directory.StoredGroup{}, directory.ErrInvalidValue
	}
	g.ID = f.id()
	f.GroupRows[g.ID] = &g
	return g, nil
}

func (f *Store) Group(_ context.Context, orgID, id string) (directory.StoredGroup, error) {
	if g, ok := f.GroupRows[id]; ok && g.OrgID == orgID {
		c := *g
		c.Members = slices.Clone(g.Members)
		return c, nil
	}
	return directory.StoredGroup{}, directory.ErrNotFound
}

func (f *Store) Groups(_ context.Context, orgID string, q directory.IndexQuery, _ directory.Page) ([]directory.StoredGroup, int, error) {
	var out []directory.StoredGroup
	for _, g := range f.GroupRows {
		if g.OrgID == orgID && (q.Col != directory.IndexDisplayName || g.DisplayNameIndex == q.Value) {
			out = append(out, *g)
		}
	}
	return out, len(out), nil
}

func (f *Store) UpdateGroup(ctx context.Context, orgID, id string, u directory.GroupUpdate) (directory.StoredGroup, error) {
	g, ok := f.GroupRows[id]
	if !ok || g.OrgID != orgID {
		return directory.StoredGroup{}, directory.ErrNotFound
	}
	if !f.inOrg(orgID, u.Members) || !f.inOrg(orgID, u.Add) {
		return directory.StoredGroup{}, directory.ErrInvalidValue
	}
	if u.Attrs != nil {
		g.Sealed, g.DisplayNameIndex, g.ExternalIDIndex = u.Attrs.Sealed, u.Attrs.DisplayNameIndex, u.Attrs.ExternalIDIndex
	}
	if u.ReplaceMembers {
		g.Members = nil
	}
	g.Members = slices.DeleteFunc(g.Members, func(m string) bool { return slices.Contains(u.Remove, m) })
	for _, a := range append(slices.Clone(u.Members), u.Add...) {
		if !slices.Contains(g.Members, a) {
			g.Members = append(g.Members, a)
		}
	}
	return f.Group(ctx, orgID, id)
}

func (f *Store) DeleteGroup(_ context.Context, orgID, id string) error {
	if g, ok := f.GroupRows[id]; ok && g.OrgID == orgID {
		delete(f.GroupRows, id)
		return nil
	}
	return directory.ErrNotFound
}

func (f *Store) SetGroupRole(_ context.Context, orgID, id string, r directory.Role) error {
	if g, ok := f.GroupRows[id]; ok && g.OrgID == orgID {
		g.Role = r
		return nil
	}
	return directory.ErrNotFound
}

func (f *Store) Inputs(_ context.Context, orgID string, ids []string) ([]directory.Inputs, error) {
	var out []directory.Inputs
	for _, u := range f.UserRows {
		if u.OrgID != orgID || u.UserID == "" || (ids != nil && !slices.Contains(ids, u.ID)) {
			continue
		}
		in := directory.Inputs{SCIMID: u.ID, UserID: u.UserID, Active: u.Active}
		for _, g := range f.GroupRows {
			if g.OrgID == orgID && g.Role != "" && slices.Contains(g.Members, u.ID) {
				in.GroupRoles = append(in.GroupRoles, g.Role)
			}
		}
		out = append(out, in)
	}
	return out, nil
}

func (f *Store) Memberships(_ context.Context, orgID string) ([]directory.Membership, error) {
	var out []directory.Membership
	for id, m := range f.Members[orgID] {
		out = append(out, directory.Membership{UserID: id, Role: m.Role, Source: m.Source})
	}
	return out, nil
}

func (f *Store) AddMember(orgID, userID string, r directory.Role) {
	if f.Members[orgID] == nil {
		f.Members[orgID] = map[string]Member{}
	}
	f.Members[orgID][userID] = Member{Role: r, Source: directory.SourceLocal}
	f.Sessions[orgID+"/"+userID] = 1
	f.PATs[orgID+"/"+userID] = 1
}

func (f *Store) Apply(_ context.Context, orgID string, top directory.Role, changes []directory.MembershipChange) (directory.ApplyResult, error) {
	return f.apply(orgID, top, changes, directory.SourceSCIM), nil
}

func (f *Store) apply(orgID string, top directory.Role, changes []directory.MembershipChange, src directory.Source) directory.ApplyResult {
	var holders []string
	for id, m := range f.Members[orgID] {
		if m.Role == top {
			holders = append(holders, id)
		}
	}
	run, held := directory.Guard(top, holders, changes)
	res := directory.ApplyResult{Held: held}
	if f.Members[orgID] == nil {
		f.Members[orgID] = map[string]Member{}
	}
	for _, c := range run {
		cur, had := f.Members[orgID][c.UserID]
		key := orgID + "/" + c.UserID
		switch c.Op {
		case directory.OpUpsert:
			if had && cur.Role == c.Role && cur.Source == src {
				continue
			}
			f.Members[orgID][c.UserID] = Member{Role: c.Role, Source: src}
		case directory.OpSetRole:
			if !had {
				continue
			}
			f.Members[orgID][c.UserID] = Member{Role: c.Role, Source: cur.Source}
		case directory.OpSuspend, directory.OpRemove:
			if !had {
				continue
			}
			delete(f.Members[orgID], c.UserID)
			delete(f.Sessions, key)
			delete(f.PATs, key)
		}
		res.Applied = append(res.Applied, directory.Applied{MembershipChange: c, From: cur.Role, Subject: "sub-" + c.UserID})
	}
	return res
}

func (f *Store) SetMode(_ context.Context, orgID string, from, to directory.Mode, top directory.Role, plan []directory.MembershipChange) (directory.ApplyResult, error) {
	cur, _ := f.Settings(context.Background(), orgID)
	if cur.Mode != from {
		return directory.ApplyResult{}, directory.ErrStalePreview
	}
	if _, ok := f.keys[orgID]; !ok {
		return directory.ApplyResult{}, directory.ErrNotFound
	}
	f.SetModeDirect(orgID, to)
	var res directory.ApplyResult
	if to == directory.ModeSCIM {
		res = f.apply(orgID, top, plan, directory.SourceSCIM)
		for id, m := range f.Members[orgID] {
			f.Members[orgID][id] = Member{Role: m.Role, Source: directory.SourceSCIM}
		}
		f.Invites[orgID] = 0
	} else {
		for id, m := range f.Members[orgID] {
			f.Members[orgID][id] = Member{Role: m.Role, Source: directory.SourceLocal}
		}
	}
	return res, nil
}

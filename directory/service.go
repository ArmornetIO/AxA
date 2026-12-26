package directory

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ArmornetIO/axa"
)

type Config struct {
	Store Store // required
	Roles Roles // required, at least one, highest first
	// Sealer is required: rows hold names and emails.
	Sealer axa.ConfigSealer
	// Connectors answers whether a connector is the org's own and not global.
	Connectors OrgConnectors
	// OnRemoved drops what the host granted the person in the org. Its error
	// is returned to the caller, which keeps its record so a retry finds them.
	OnRemoved func(ctx context.Context, r Removal) error
	// OnChange receives every change for audit. Nil drops them.
	OnChange func(ctx context.Context, c Change)
}

// OrgConnectors is declared here, where it is consumed.
type OrgConnectors interface {
	ListConnectorIDs(ctx context.Context, orgID string) ([]string, error)
	IsGlobalConnector(ctx context.Context, connectorID string) (bool, error)
}

type Service struct {
	cfg Config
}

func New(cfg Config) (*Service, error) {
	switch {
	case cfg.Store == nil:
		return nil, errors.New("directory: Store is required")
	case len(cfg.Roles) == 0:
		return nil, errors.New("directory: Roles is required")
	case cfg.Sealer == nil:
		return nil, errors.New("directory: Sealer is required, rows hold names and emails")
	case cfg.Connectors == nil:
		return nil, errors.New("directory: Connectors is required")
	}
	return &Service{cfg: cfg}, nil
}

func (s *Service) Roles() Roles { return slices.Clone(s.cfg.Roles) }

func (s *Service) Settings(ctx context.Context, orgID string) (Settings, error) {
	st, err := s.cfg.Store.Settings(ctx, orgID)
	out := Settings{Mode: st.Mode, DefaultRole: s.cfg.Roles[len(s.cfg.Roles)-1]}
	if st.DefaultRole != nil {
		out.DefaultRole = *st.DefaultRole
	}
	return out, err
}

// Managed is the org's mode; anything but ModeOff means people and invites
// are the directory's, not an admin's.
func (s *Service) Managed(ctx context.Context, orgID string) (Mode, error) {
	st, err := s.cfg.Store.Settings(ctx, orgID)
	return st.Mode, err
}

func (s *Service) Counts(ctx context.Context, orgID string) (Counts, error) {
	return s.cfg.Store.Counts(ctx, orgID)
}

func (s *Service) SetDefaultRole(ctx context.Context, orgID string, r Role) error {
	if r != "" && !slices.Contains(s.cfg.Roles, r) {
		return ErrUnknownRole
	}
	// The setting lives on the org's directory row, which the first push
	// would otherwise create: an owner may choose it before any push.
	if _, err := s.orgKey(ctx, orgID); err != nil {
		return err
	}
	if err := s.cfg.Store.SetDefaultRole(ctx, orgID, r); err != nil {
		return err
	}
	return s.recompute(ctx, orgID, nil)
}

func (s *Service) emit(ctx context.Context, kind ChangeKind, orgID, userID string) {
	if s.cfg.OnChange != nil {
		s.cfg.OnChange(ctx, Change{Kind: kind, OrgID: orgID, UserID: userID, Source: SourceSCIM})
	}
}

// --- sealing and indexes ---

const indexKeyLen = 32

// orgKey is random per org rather than derived from a platform secret: one
// pepper would index the same email alike in every org, linking a person
// across tenants in a leaked database, and a derived key would change on
// rotation and break every stored index.
func (s *Service) orgKey(ctx context.Context, orgID string) ([]byte, error) {
	raw := make([]byte, indexKeyLen)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("directory: index key: %w", err)
	}
	offer, err := s.cfg.Sealer.Seal(raw)
	if err != nil {
		return nil, fmt.Errorf("directory: seal index key: %w", err)
	}
	sealed, err := s.cfg.Store.IndexKey(ctx, orgID, offer)
	if err != nil {
		return nil, err
	}
	key, err := s.cfg.Sealer.Open(sealed)
	if err != nil {
		return nil, fmt.Errorf("directory: open index key: %w", err)
	}
	return key, nil
}

// index is the keyed lookup for one attribute. kind keeps equal strings in
// different attributes apart; caseExact false attributes (userName,
// displayName in RFC 7643) are folded so the IdP's lookups match.
func index(key []byte, kind FilterAttr, value string) string {
	if value == "" {
		return ""
	}
	if kind != FilterExternalID {
		value = strings.ToLower(strings.TrimSpace(value))
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(kind))
	m.Write([]byte{0})
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Service) seal(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return s.cfg.Sealer.Seal(b)
}

func (s *Service) open(sealed []byte, v any) error {
	b, err := s.cfg.Sealer.Open(sealed)
	if err != nil {
		return fmt.Errorf("directory: open: %w", err)
	}
	return json.Unmarshal(b, v)
}

func (s *Service) indexQuery(key []byte, f Filter) (IndexQuery, error) {
	switch f.Attr {
	case "":
		return IndexQuery{}, nil
	case FilterUserName:
		return IndexQuery{Col: IndexUserName, Value: index(key, f.Attr, f.Value)}, nil
	case FilterExternalID:
		return IndexQuery{Col: IndexExternalID, Value: index(key, f.Attr, f.Value)}, nil
	case FilterDisplayName:
		return IndexQuery{Col: IndexDisplayName, Value: index(key, f.Attr, f.Value)}, nil
	}
	return IndexQuery{}, ErrInvalidValue
}

func clampPage(p Page) Page {
	if p.StartIndex < 1 {
		p.StartIndex = 1
	}
	if p.Count <= 0 || p.Count > MaxPage {
		p.Count = MaxPage
	}
	return p
}

// --- users ---

func (s *Service) storedUser(key []byte, orgID string, active bool, a UserAttributes) (StoredUser, error) {
	if strings.TrimSpace(a.UserName) == "" {
		return StoredUser{}, ErrInvalidValue
	}
	sealed, err := s.seal(a)
	if err != nil {
		return StoredUser{}, err
	}
	return StoredUser{
		OrgID:           orgID,
		UserNameIndex:   index(key, FilterUserName, a.UserName),
		ExternalIDIndex: index(key, FilterExternalID, a.ExternalID),
		Active:          active,
		Sealed:          sealed,
	}, nil
}

func (s *Service) user(su StoredUser) (User, error) {
	u := User{ID: su.ID, Active: su.Active, Linked: su.UserID != "", Created: su.Created, Modified: su.Modified}
	return u, s.open(su.Sealed, &u.Attrs)
}

func (s *Service) CreateUser(ctx context.Context, orgID string, active bool, a UserAttributes) (User, error) {
	key, err := s.orgKey(ctx, orgID)
	if err != nil {
		return User{}, err
	}
	su, err := s.storedUser(key, orgID, active, a)
	if err != nil {
		return User{}, err
	}
	su, err = s.cfg.Store.CreateUser(ctx, su)
	if err != nil {
		return User{}, err
	}
	s.emit(ctx, ChangeUserCreated, orgID, "")
	return s.user(su)
}

func (s *Service) GetUser(ctx context.Context, orgID, id string) (User, error) {
	su, err := s.cfg.Store.User(ctx, orgID, id)
	if err != nil {
		return User{}, err
	}
	return s.user(su)
}

func (s *Service) FindUsers(ctx context.Context, orgID string, f Filter, page Page) ([]User, int, error) {
	if f.Attr == FilterDisplayName {
		return nil, 0, ErrInvalidValue
	}
	key, err := s.orgKey(ctx, orgID)
	if err != nil {
		return nil, 0, err
	}
	q, err := s.indexQuery(key, f)
	if err != nil {
		return nil, 0, err
	}
	rows, total, err := s.cfg.Store.Users(ctx, orgID, q, clampPage(page))
	if err != nil {
		return nil, 0, err
	}
	out := make([]User, 0, len(rows))
	for _, r := range rows {
		u, err := s.user(r)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, nil
}

func (s *Service) ReplaceUser(ctx context.Context, orgID, id string, active bool, a UserAttributes) (User, error) {
	cur, err := s.cfg.Store.User(ctx, orgID, id)
	if err != nil {
		return User{}, err
	}
	key, err := s.orgKey(ctx, orgID)
	if err != nil {
		return User{}, err
	}
	su, err := s.storedUser(key, orgID, active, a)
	if err != nil {
		return User{}, err
	}
	su.ID, su.UserID = cur.ID, cur.UserID
	// The membership moves first: a change the last-owner guard holds refuses
	// the whole write, so the row never says inactive while the person is in.
	if cur.Active != active && cur.UserID != "" {
		if err := s.applyUser(ctx, orgID, id, &active); err != nil {
			return User{}, err
		}
	}
	su, err = s.cfg.Store.UpdateUser(ctx, su)
	if err != nil {
		return User{}, err
	}
	s.emit(ctx, ChangeUserUpdated, orgID, su.UserID)
	return s.user(su)
}

// applyUser moves one linked SCIM user's membership to what the directory
// says, as if their active flag were *active (nil: as stored). It does
// nothing outside scim mode, and answers ErrLastOwner when the guard
// held the change, so the IdP sees a refusal instead of a success that did
// not happen.
func (s *Service) applyUser(ctx context.Context, orgID, scimID string, active *bool) error {
	st, err := s.Settings(ctx, orgID)
	if err != nil || st.Mode != ModeSCIM {
		return err
	}
	ins, err := s.cfg.Store.Inputs(ctx, orgID, []string{scimID})
	if err != nil || len(ins) == 0 {
		return err
	}
	in := ins[0]
	if active != nil {
		in.Active = *active
	}
	return s.applyHeld(ctx, orgID, []MembershipChange{s.effective(in, st.DefaultRole)})
}

// applyHeld is apply for a change made on one person's behalf: a hold is a
// refusal.
func (s *Service) applyHeld(ctx context.Context, orgID string, changes []MembershipChange) error {
	res, err := s.cfg.Store.Apply(ctx, orgID, s.cfg.Roles[0], changes)
	if err != nil {
		return err
	}
	if err := s.report(ctx, orgID, res); err != nil {
		return err
	}
	if len(res.Held) > 0 {
		return ErrLastOwner
	}
	return nil
}

// DeleteUser ends a linked person's membership before dropping the row, so a
// failed removal leaves the row for the IdP's retry to find.
func (s *Service) DeleteUser(ctx context.Context, orgID, id string) error {
	su, err := s.cfg.Store.User(ctx, orgID, id)
	if err != nil {
		return err
	}
	if su.UserID != "" {
		st, err := s.Settings(ctx, orgID)
		if err != nil {
			return err
		}
		if st.Mode == ModeSCIM {
			if err := s.applyHeld(ctx, orgID, []MembershipChange{{UserID: su.UserID, Op: OpRemove}}); err != nil {
				return err
			}
		}
	}
	if err := s.cfg.Store.DeleteUser(ctx, orgID, id); err != nil {
		return err
	}
	s.emit(ctx, ChangeUserDeleted, orgID, su.UserID)
	return nil
}

// --- groups ---

func (s *Service) groupAttrs(key []byte, a GroupAttributes) (StoredGroupAttrs, error) {
	if strings.TrimSpace(a.DisplayName) == "" {
		return StoredGroupAttrs{}, ErrInvalidValue
	}
	sealed, err := s.seal(a)
	if err != nil {
		return StoredGroupAttrs{}, err
	}
	return StoredGroupAttrs{
		Sealed:           sealed,
		DisplayNameIndex: index(key, FilterDisplayName, a.DisplayName),
		ExternalIDIndex:  index(key, FilterExternalID, a.ExternalID),
	}, nil
}

func (s *Service) group(sg StoredGroup) (Group, error) {
	g := Group{ID: sg.ID, Role: sg.Role, Members: sg.Members, Created: sg.Created, Modified: sg.Modified}
	return g, s.open(sg.Sealed, &g.Attrs)
}

func (s *Service) CreateGroup(ctx context.Context, orgID string, a GroupAttributes, members []string) (Group, error) {
	key, err := s.orgKey(ctx, orgID)
	if err != nil {
		return Group{}, err
	}
	ga, err := s.groupAttrs(key, a)
	if err != nil {
		return Group{}, err
	}
	sg, err := s.cfg.Store.CreateGroup(ctx, StoredGroup{
		OrgID: orgID, DisplayNameIndex: ga.DisplayNameIndex, ExternalIDIndex: ga.ExternalIDIndex,
		Sealed: ga.Sealed, Members: dedupe(members),
	})
	if err != nil {
		return Group{}, err
	}
	s.emit(ctx, ChangeGroupChanged, orgID, "")
	// A new group has no role yet, so no member's role can change.
	return s.group(sg)
}

func (s *Service) GetGroup(ctx context.Context, orgID, id string) (Group, error) {
	sg, err := s.cfg.Store.Group(ctx, orgID, id)
	if err != nil {
		return Group{}, err
	}
	return s.group(sg)
}

func (s *Service) FindGroups(ctx context.Context, orgID string, f Filter, page Page) ([]Group, int, error) {
	if f.Attr == FilterUserName {
		return nil, 0, ErrInvalidValue
	}
	key, err := s.orgKey(ctx, orgID)
	if err != nil {
		return nil, 0, err
	}
	q, err := s.indexQuery(key, f)
	if err != nil {
		return nil, 0, err
	}
	rows, total, err := s.cfg.Store.Groups(ctx, orgID, q, clampPage(page))
	if err != nil {
		return nil, 0, err
	}
	out := make([]Group, 0, len(rows))
	for _, r := range rows {
		g, err := s.group(r)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, g)
	}
	return out, total, nil
}

func (s *Service) PatchGroup(ctx context.Context, orgID, id string, p GroupPatch) (Group, error) {
	before, err := s.cfg.Store.Group(ctx, orgID, id)
	if err != nil {
		return Group{}, err
	}
	u := GroupUpdate{
		ReplaceMembers: p.ReplaceMembers, Members: dedupe(p.Members),
		Add: dedupe(p.Add), Remove: dedupe(p.Remove),
	}
	if p.Attrs != nil {
		key, err := s.orgKey(ctx, orgID)
		if err != nil {
			return Group{}, err
		}
		ga, err := s.groupAttrs(key, *p.Attrs)
		if err != nil {
			return Group{}, err
		}
		u.Attrs = &ga
	}
	after, err := s.cfg.Store.UpdateGroup(ctx, orgID, id, u)
	if err != nil {
		return Group{}, err
	}
	s.emit(ctx, ChangeGroupChanged, orgID, "")
	if before.Role != "" {
		if err := s.recompute(ctx, orgID, changedMembers(before.Members, after.Members)); err != nil {
			return Group{}, err
		}
	}
	return s.group(after)
}

func (s *Service) DeleteGroup(ctx context.Context, orgID, id string) error {
	g, err := s.cfg.Store.Group(ctx, orgID, id)
	if err != nil {
		return err
	}
	if err := s.cfg.Store.DeleteGroup(ctx, orgID, id); err != nil {
		return err
	}
	s.emit(ctx, ChangeGroupChanged, orgID, "")
	if g.Role == "" || len(g.Members) == 0 {
		return nil
	}
	return s.recompute(ctx, orgID, g.Members)
}

// SetGroupRole is the org admin's mapping, by our group id, so a rename
// upstream keeps it.
func (s *Service) SetGroupRole(ctx context.Context, orgID, id string, r Role) error {
	if r != "" && !slices.Contains(s.cfg.Roles, r) {
		return ErrUnknownRole
	}
	g, err := s.cfg.Store.Group(ctx, orgID, id)
	if err != nil {
		return err
	}
	if err := s.cfg.Store.SetGroupRole(ctx, orgID, id, r); err != nil {
		return err
	}
	if len(g.Members) == 0 {
		return nil
	}
	return s.recompute(ctx, orgID, g.Members)
}

func dedupe(ids []string) []string {
	if ids == nil {
		return nil
	}
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

// changedMembers is everyone who joined or left: only their roles can move.
// Sets, not nested scans: a group can hold tens of thousands of people.
func changedMembers(before, after []string) []string {
	in := func(ids []string) map[string]bool {
		m := make(map[string]bool, len(ids))
		for _, id := range ids {
			m[id] = true
		}
		return m
	}
	b, a := in(before), in(after)
	var out []string
	for _, id := range before {
		if !a[id] {
			out = append(out, id)
		}
	}
	for _, id := range after {
		if !b[id] {
			out = append(out, id)
		}
	}
	return out
}

// --- effective roles ---

// effective is what one linked user should hold: nothing while inactive, else
// the highest role among their mapped groups, else the org's default.
func (s *Service) effective(in Inputs, defaultRole Role) MembershipChange {
	if !in.Active {
		return MembershipChange{UserID: in.UserID, Op: OpSuspend}
	}
	role := defaultRole
	for _, r := range s.cfg.Roles {
		if slices.Contains(in.GroupRoles, r) {
			role = r
			break
		}
	}
	if role == "" {
		return MembershipChange{UserID: in.UserID, Op: OpRemove}
	}
	return MembershipChange{UserID: in.UserID, Op: OpUpsert, Role: role}
}

// recompute brings the memberships of the given SCIM users (nil: every linked
// user) in line with the directory. It changes nothing outside scim mode: a
// token turns on provisioning, only the mode turns on authority.
func (s *Service) recompute(ctx context.Context, orgID string, scimIDs []string) error {
	if scimIDs != nil && len(scimIDs) == 0 {
		return nil
	}
	st, err := s.Settings(ctx, orgID)
	if err != nil || st.Mode != ModeSCIM {
		return err
	}
	ins, err := s.cfg.Store.Inputs(ctx, orgID, scimIDs)
	if err != nil {
		return err
	}
	changes := make([]MembershipChange, 0, len(ins))
	for _, in := range ins {
		changes = append(changes, s.effective(in, st.DefaultRole))
	}
	return s.apply(ctx, orgID, changes)
}

// apply writes changes and tells the host and the audit what took effect. A
// removal's host hook runs after the row is gone; its error comes back so the
// caller keeps whatever lets a retry find the person.
func (s *Service) apply(ctx context.Context, orgID string, changes []MembershipChange) error {
	if len(changes) == 0 {
		return nil
	}
	res, err := s.cfg.Store.Apply(ctx, orgID, s.cfg.Roles[0], changes)
	if err != nil {
		return err
	}
	return s.report(ctx, orgID, res)
}

func (s *Service) report(ctx context.Context, orgID string, res ApplyResult) error {
	for _, id := range res.Held {
		s.emit(ctx, ChangeLastOwnerHeld, orgID, id)
	}
	var errs []error
	for _, a := range res.Applied {
		switch {
		case a.Op == OpUpsert && a.From == "":
			s.emit(ctx, ChangeMemberAdded, orgID, a.UserID)
		case a.Op == OpUpsert, a.Op == OpSetRole:
			s.emit(ctx, ChangeMemberRole, orgID, a.UserID)
		case a.Op == OpSuspend:
			s.emit(ctx, ChangeMemberSuspended, orgID, a.UserID)
		case a.Op == OpRemove:
			s.emit(ctx, ChangeMemberRemoved, orgID, a.UserID)
			if s.cfg.OnRemoved != nil {
				if err := s.cfg.OnRemoved(ctx, Removal{OrgID: orgID, UserID: a.UserID, Subject: a.Subject}); err != nil {
					errs = append(errs, fmt.Errorf("directory: host removal of %s: %w", a.UserID, err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// SetRole changes a member's role by hand. ErrNotFound for someone not in the
// org, ErrLastOwner when it would leave the org with no holder of the top
// role; the check and the write share the store's lock.
func (s *Service) SetRole(ctx context.Context, orgID, userID string, role Role) error {
	if !slices.Contains(s.cfg.Roles, role) {
		return ErrUnknownRole
	}
	res, err := s.cfg.Store.Apply(ctx, orgID, s.cfg.Roles[0], []MembershipChange{{UserID: userID, Op: OpSetRole, Role: role}})
	if err != nil {
		return err
	}
	if err := s.report(ctx, orgID, res); err != nil {
		return err
	}
	switch {
	case len(res.Held) > 0:
		return ErrLastOwner
	case len(res.Applied) == 0:
		return ErrNotFound
	}
	return nil
}

// Remove ends a person's membership in the org as the directory would: the
// row, the org's sessions and PATs, then the host's own grants. It is how an
// admin removes someone by hand, so it says what did not happen: ErrNotFound
// for someone not in the org, ErrLastOwner when the last-owner guard held it.
func (s *Service) Remove(ctx context.Context, orgID, userID string) error {
	res, err := s.cfg.Store.Apply(ctx, orgID, s.cfg.Roles[0], []MembershipChange{{UserID: userID, Op: OpRemove}})
	if err != nil {
		return err
	}
	if err := s.report(ctx, orgID, res); err != nil {
		return err
	}
	switch {
	case len(res.Held) > 0:
		return ErrLastOwner
	case len(res.Applied) == 0:
		return ErrNotFound
	}
	return nil
}

package directory

import (
	"context"
	"slices"
	"time"
)

// Store persists the directory as bytes: the service seals attributes and
// computes indexes before anything reaches it. Every method is bound to orgID
// in SQL, including the ones a SCIM token reaches.
type Store interface {
	// IndexKey returns the org's sealed index key, storing offer first if the
	// org has none (insert-if-absent, so two writers agree).
	IndexKey(ctx context.Context, orgID string, offer []byte) ([]byte, error)
	// Settings reads an org with no row as ModeOff and a nil DefaultRole.
	Settings(ctx context.Context, orgID string) (StoredSettings, error)
	SetDefaultRole(ctx context.Context, orgID string, r Role) error
	Counts(ctx context.Context, orgID string) (Counts, error)

	// PutToken revokes the org's live token in the same transaction.
	PutToken(ctx context.Context, orgID, prefix, hash string) error
	RevokeToken(ctx context.Context, orgID string) error
	TokenStatus(ctx context.Context, orgID string) (TokenStatus, error)
	// TokensByPrefix returns live tokens only.
	TokensByPrefix(ctx context.Context, prefix string) ([]StoredToken, error)
	TouchToken(ctx context.Context, id string) error

	CreateUser(ctx context.Context, u StoredUser) (StoredUser, error) // ErrUniqueness
	User(ctx context.Context, orgID, id string) (StoredUser, error)   // ErrNotFound
	UserByPerson(ctx context.Context, orgID, userID string) (StoredUser, error)
	Users(ctx context.Context, orgID string, q IndexQuery, page Page) ([]StoredUser, int, error)
	UpdateUser(ctx context.Context, u StoredUser) (StoredUser, error)
	DeleteUser(ctx context.Context, orgID, id string) error
	// LinkUser sets user_id only on a row with none, and refuses (ErrUniqueness)
	// a person already linked to another row in the org.
	LinkUser(ctx context.Context, orgID, id, userID string) (bool, error)

	// CreateGroup writes the group and its members in one transaction; a
	// member id not in the org is ErrInvalidValue and nothing is written.
	CreateGroup(ctx context.Context, g StoredGroup) (StoredGroup, error)
	Group(ctx context.Context, orgID, id string) (StoredGroup, error)
	Groups(ctx context.Context, orgID string, q IndexQuery, page Page) ([]StoredGroup, int, error)
	UpdateGroup(ctx context.Context, orgID, id string, u GroupUpdate) (StoredGroup, error)
	DeleteGroup(ctx context.Context, orgID, id string) error
	SetGroupRole(ctx context.Context, orgID, id string, r Role) error

	// Inputs returns what each linked SCIM user's role is computed from; nil
	// ids means every linked user in the org. Unlinked rows are left out.
	Inputs(ctx context.Context, orgID string, ids []string) ([]Inputs, error)
	Memberships(ctx context.Context, orgID string) ([]Membership, error)
	// Apply writes membership changes in one transaction, holding back any
	// that Guard holds under a lock on the org's top-role rows.
	Apply(ctx context.Context, orgID string, top Role, changes []MembershipChange) (ApplyResult, error)
	// SetMode moves the org from one mode to another in one transaction:
	// ErrStalePreview when the org is no longer in from. Into scim it applies
	// plan as Apply does, marks every remaining row scim and revokes the
	// org's open invites; out of scim it marks the org's scim rows local.
	SetMode(ctx context.Context, orgID string, from, to Mode, top Role, plan []MembershipChange) (ApplyResult, error)
}

type StoredToken struct {
	ID, OrgID, Hash string
}

type IndexColumn string

const (
	IndexNone        IndexColumn = ""
	IndexUserName    IndexColumn = "user_name_index"
	IndexExternalID  IndexColumn = "external_id_index"
	IndexDisplayName IndexColumn = "display_name_index"
)

type IndexQuery struct {
	Col   IndexColumn
	Value string
}

type StoredUser struct {
	ID, OrgID       string
	UserNameIndex   string
	ExternalIDIndex string // "" when none was sent
	Active          bool
	UserID          string // "" until linked
	Sealed          []byte
	Created         time.Time
	Modified        time.Time
}

type StoredGroup struct {
	ID, OrgID        string
	DisplayNameIndex string
	ExternalIDIndex  string
	Role             Role
	Sealed           []byte
	Members          []string
	Created          time.Time
	Modified         time.Time
}

// GroupUpdate is a GroupPatch after sealing. Add and Remove never share an
// id, so the order a store applies them in cannot matter.
type GroupUpdate struct {
	Attrs          *StoredGroupAttrs
	ReplaceMembers bool
	Members        []string
	Add            []string
	Remove         []string
}

type StoredGroupAttrs struct {
	Sealed           []byte
	DisplayNameIndex string
	ExternalIDIndex  string
}

// Inputs are what one linked user's effective role is computed from.
type Inputs struct {
	SCIMID     string
	UserID     string
	Active     bool
	GroupRoles []Role // mapped roles of the groups they are in
}

type Membership struct {
	UserID string
	Role   Role
	Source Source
}

type ChangeOp string

const (
	OpUpsert  ChangeOp = "upsert"  // write the row with Role, source of the mode
	OpSuspend ChangeOp = "suspend" // delete the row, the org's sessions and PATs; keep grants
	OpRemove  ChangeOp = "remove"  // delete the row, the org's sessions and PATs
	// OpSetRole changes an existing row's Role and nothing else: an admin's
	// edit, which must neither add a member nor hand the row to a directory.
	OpSetRole ChangeOp = "set_role"
)

type MembershipChange struct {
	UserID string
	Op     ChangeOp
	Role   Role // with OpUpsert and OpSetRole
}

// Applied is a change that took effect; no-ops are left out.
type Applied struct {
	MembershipChange
	From    Role   // "" when there was no row
	Subject string // the person's subject, for OpRemove
}

type ApplyResult struct {
	Applied []Applied
	Held    []string // user ids Guard held back
}

// Guard returns the changes that may run and the users held back: a change
// that would leave the org with no holder of top is held for that person and
// the rest still apply. holders are the org's current top-role users, read
// under the lock the store holds while it applies the result.
func Guard(top Role, holders []string, changes []MembershipChange) (apply []MembershipChange, held []string) {
	left := slices.Clone(holders)
	// Promotions first, so a batch that hands top from one person to another
	// is not held for the order it was written in.
	ordered := slices.Clone(changes)
	slices.SortStableFunc(ordered, func(a, b MembershipChange) int {
		return boolRank(!keepsTop(top, a)) - boolRank(!keepsTop(top, b))
	})
	for _, c := range ordered {
		i := slices.Index(left, c.UserID)
		keepsTop := keepsTop(top, c)
		switch {
		case keepsTop && i < 0:
			left = append(left, c.UserID)
		case !keepsTop && i >= 0 && len(left) == 1:
			held = append(held, c.UserID)
			continue
		case !keepsTop && i >= 0:
			left = slices.Delete(left, i, i+1)
		}
		apply = append(apply, c)
	}
	return apply, held
}

func keepsTop(top Role, c MembershipChange) bool {
	return (c.Op == OpUpsert || c.Op == OpSetRole) && c.Role == top
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

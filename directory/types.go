// Package directory hands an org's memberships to its own directory. In scim
// mode the org's IdP decides who is in the org and with what role, through
// SCIM pushes and the person's own sign-in; the host keeps deciding what each
// role may do.
//
// It imports only authn and the root package: persistence, the sealer and what
// the host grants a person are seams, so any host can embed it.
package directory

import (
	"errors"
	"time"
)

// Mode is who decides an org's memberships.
type Mode string

const (
	ModeOff    Mode = "off"    // people and invites, as before
	ModeClaims Mode = "claims" // the org's IdP groups at each sign-in
	ModeSCIM   Mode = "scim"   // the org's directory, pushed over SCIM
)

// Role is a host-declared membership role; directory never interprets one.
type Role string

// Roles is the host's vocabulary, highest first: the first is the role the
// last-owner guard protects.
type Roles []Role

// Source says who wrote an organization_users row; the directory touches only
// rows of its own mode's source.
type Source string

const (
	SourceLocal  Source = "local"
	SourceClaims Source = "claims"
	SourceSCIM   Source = "scim"
)

type Settings struct {
	Mode Mode
	// DefaultRole is what an active, linked user in no mapped group gets;
	// "" is none.
	DefaultRole Role
}

// StoredSettings is Settings as the store keeps it. A nil DefaultRole was
// never set and reads as the host's lowest role, so the vocabulary stays the
// host's.
type StoredSettings struct {
	Mode        Mode
	DefaultRole *Role
}

// UserAttributes are the SCIM user fields kept, sealed as one blob.
type UserAttributes struct {
	UserName    string  `json:"userName"`
	ExternalID  string  `json:"externalId,omitempty"`
	Name        Name    `json:"name,omitzero"`
	DisplayName string  `json:"displayName,omitempty"`
	Emails      []Email `json:"emails,omitempty"`
}

type Name struct {
	GivenName  string `json:"givenName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	Formatted  string `json:"formatted,omitempty"`
}

type Email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type GroupAttributes struct {
	DisplayName string `json:"displayName"`
	ExternalID  string `json:"externalId,omitempty"`
}

// User and Group are what the service hands the SCIM adapter: plaintext,
// org-scoped by construction.
type User struct {
	ID       string
	Active   bool
	Linked   bool // a person signed in and claimed this row; never their id
	Attrs    UserAttributes
	Created  time.Time
	Modified time.Time
}

type Group struct {
	ID       string
	Role     Role // "" is unmapped
	Attrs    GroupAttributes
	Members  []string // SCIM user ids
	Created  time.Time
	Modified time.Time
}

// GroupPatch is a group change applied in one transaction. Member edits are
// their own operations rather than a read-modify-write, so two pushes adding
// different people never lose one.
type GroupPatch struct {
	Attrs          *GroupAttributes
	ReplaceMembers bool     // Members is the whole set; none empties the group
	Members        []string // with ReplaceMembers
	Add            []string
	Remove         []string
}

// ChangeKind is closed; the host's audit records it verbatim.
type ChangeKind string

const (
	ChangeUserCreated      ChangeKind = "scim_user_created"
	ChangeUserUpdated      ChangeKind = "scim_user_updated"
	ChangeUserDeleted      ChangeKind = "scim_user_deleted"
	ChangeGroupChanged     ChangeKind = "scim_group_changed"
	ChangeMemberAdded      ChangeKind = "member_added"
	ChangeMemberRole       ChangeKind = "member_role_changed"
	ChangeMemberSuspended  ChangeKind = "member_suspended"
	ChangeMemberRemoved    ChangeKind = "member_removed"
	ChangeLastOwnerHeld    ChangeKind = "last_owner_held"
	ChangeModeChanged      ChangeKind = "mode_changed"
	ChangeSCIMTokenMinted  ChangeKind = "scim_token_minted"  // #nosec G101 -- an audit event name
	ChangeSCIMTokenRevoked ChangeKind = "scim_token_revoked" // #nosec G101 -- an audit event name
	ChangeLinkRefused      ChangeKind = "link_refused"
)

// Change never carries an email or a name: it is written to logs.
type Change struct {
	Kind   ChangeKind
	OrgID  string
	UserID string // "" when no person is linked yet
	Source Source
}

// Removal is what the host is told so it can drop its own grants.
type Removal struct {
	OrgID   string
	UserID  string
	Subject string
}

type TokenStatus struct {
	Active   bool
	Created  time.Time
	LastUsed time.Time
}

// SignIn is a verified sign-in into OrgID, as the callback saw it.
type SignIn struct {
	OrgID, UserID, Subject, ConnectorID string
	Email                               string // used for the index, never stored
	EmailVerified                       bool
}

// JoinResult.Managed false: the host's normal join runs. True: Role is final
// ("" is an org-less session).
type JoinResult struct {
	Managed bool
	Role    Role
}

type Filter struct {
	Attr  FilterAttr // "" lists all
	Value string
}

type FilterAttr string

const (
	FilterUserName    FilterAttr = "userName"
	FilterExternalID  FilterAttr = "externalId"
	FilterDisplayName FilterAttr = "displayName"
)

// Page is SCIM's: StartIndex is 1-based.
type Page struct{ StartIndex, Count int }

// MaxPage bounds one list response; ServiceProviderConfig advertises it.
const MaxPage = 100

type Preview struct {
	Keeps, Changes, Gains, Removes []PreviewRow
	Refused                        Refusal // "" when the commit may proceed
	Hash                           string  // what SetMode must be sent
}

type PreviewRow struct {
	UserID   string
	From, To Role // From "" for a gain, To "" for a removal
}

type Refusal string

const (
	RefusedNoOwner       Refusal = "no_owner"
	RefusedRemovesCaller Refusal = "removes_caller"
)

// Counts summarise an org's directory for its admins.
type Counts struct {
	Users, Linked, Groups int
}

// Sentinels the adapters map to statuses.
var (
	ErrNotFound      = errors.New("directory: not found")                              // 404
	ErrUniqueness    = errors.New("directory: already in use")                         // 409 uniqueness
	ErrInvalidValue  = errors.New("directory: invalid value")                          // 400 invalidValue
	ErrUnauthorized  = errors.New("directory: unknown token")                          // 401
	ErrStalePreview  = errors.New("directory: preview is stale")                       // 409 stale_preview
	ErrManaged       = errors.New("directory: managed by the org's directory")         // 409 directory_managed
	ErrBadTransition = errors.New("directory: mode change not allowed")                // 409
	ErrUnknownRole   = errors.New("directory: role not in the vocabulary")             // 400
	ErrRefused       = errors.New("directory: the mode change would lock out the org") // 409 with Preview.Refused
	ErrLastOwner     = errors.New("directory: would remove the last owner")            // 400
)

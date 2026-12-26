package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/lib/pq"

	"github.com/ArmornetIO/axa/directory"
)

// DirectoryStore keeps an org's directory: settings, SCIM token, pushed users
// and groups, and the membership rows the directory writes. Every statement is
// bound to org_id, including the ones a SCIM token reaches; sealed columns are
// opaque here.
//
// @aag component=store-directory
// @aag layer=data
// @aag boundary=internal
// @aag description=An org's directory settings and its SCIM users and groups, sealed by the host
// @aag handles-data=pii
// @aag stores=org_directories,scim_users,scim_groups
// @aag participates-in=sealed-persistence
type DirectoryStore struct {
	db *sql.DB
}

func NewDirectoryStore(db *sql.DB) *DirectoryStore { return &DirectoryStore{db: db} }

var _ directory.Store = (*DirectoryStore)(nil)

func uniqueViolation(err error) bool {
	var pe *pq.Error
	return errors.As(err, &pe) && pe.Code == "23505"
}

// badID maps a malformed uuid to not found: an id is the IdP's to send, and a
// typo must read as an unknown resource, not a server error.
func badID(err error) bool {
	var pe *pq.Error
	return errors.As(err, &pe) && pe.Code == "22P02"
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) || badID(err) {
		return directory.ErrNotFound
	}
	return err
}

// --- settings and key ---

func (s *DirectoryStore) IndexKey(ctx context.Context, orgID string, offer []byte) ([]byte, error) {
	const q = `
WITH ins AS (
  INSERT INTO org_directories (org_id, index_key) VALUES ($1, $2)
  ON CONFLICT (org_id) DO NOTHING
  RETURNING index_key)
SELECT index_key FROM ins
UNION ALL SELECT index_key FROM org_directories WHERE org_id = $1
LIMIT 1`
	var key []byte
	if err := s.db.QueryRowContext(ctx, q, orgID, offer).Scan(&key); err != nil {
		return nil, fmt.Errorf("pgstore: directory index key: %w", err)
	}
	return key, nil
}

func (s *DirectoryStore) Settings(ctx context.Context, orgID string) (directory.StoredSettings, error) {
	return settingsOf(ctx, s.db, orgID, "")
}

type querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

func settingsOf(ctx context.Context, db querier, orgID, lock string) (directory.StoredSettings, error) {
	st := directory.StoredSettings{Mode: directory.ModeOff}
	var role sql.NullString
	err := db.QueryRowContext(ctx, `SELECT mode, default_role FROM org_directories WHERE org_id = $1`+lock, orgID).
		Scan(&st.Mode, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("pgstore: directory settings: %w", err)
	}
	if role.Valid {
		r := directory.Role(role.String)
		st.DefaultRole = &r
	}
	return st, nil
}

// SetDefaultRole only updates: the row exists once the org has an index key,
// which every directory write creates first.
func (s *DirectoryStore) SetDefaultRole(ctx context.Context, orgID string, r directory.Role) error {
	res, err := s.db.ExecContext(ctx, `UPDATE org_directories SET default_role = $2, updated_at = now() WHERE org_id = $1`, orgID, string(r))
	if err != nil {
		return fmt.Errorf("pgstore: set default role: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return directory.ErrNotFound
	}
	return nil
}

func (s *DirectoryStore) Counts(ctx context.Context, orgID string) (directory.Counts, error) {
	const q = `
SELECT (SELECT count(*) FROM scim_users WHERE org_id = $1),
       (SELECT count(*) FROM scim_users WHERE org_id = $1 AND user_id IS NOT NULL),
       (SELECT count(*) FROM scim_groups WHERE org_id = $1)`
	var c directory.Counts
	if err := s.db.QueryRowContext(ctx, q, orgID).Scan(&c.Users, &c.Linked, &c.Groups); err != nil {
		return c, fmt.Errorf("pgstore: directory counts: %w", err)
	}
	return c, nil
}

// --- tokens ---

func (s *DirectoryStore) PutToken(ctx context.Context, orgID, prefix, hash string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE scim_tokens SET revoked_at = now() WHERE org_id = $1 AND revoked_at IS NULL`, orgID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO scim_tokens (org_id, prefix, token_hash) VALUES ($1, $2, $3)`, orgID, prefix, hash)
		return err
	})
}

func (s *DirectoryStore) RevokeToken(ctx context.Context, orgID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scim_tokens SET revoked_at = now() WHERE org_id = $1 AND revoked_at IS NULL`, orgID)
	return err
}

func (s *DirectoryStore) TokenStatus(ctx context.Context, orgID string) (directory.TokenStatus, error) {
	var (
		st   directory.TokenStatus
		used sql.NullTime
	)
	err := s.db.QueryRowContext(ctx, `SELECT created_at, last_used_at FROM scim_tokens WHERE org_id = $1 AND revoked_at IS NULL`, orgID).
		Scan(&st.Created, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("pgstore: scim token status: %w", err)
	}
	st.Active, st.LastUsed = true, used.Time
	return st, nil
}

func (s *DirectoryStore) TokensByPrefix(ctx context.Context, prefix string) ([]directory.StoredToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, org_id, token_hash FROM scim_tokens WHERE prefix = $1 AND revoked_at IS NULL`, prefix)
	if err != nil {
		return nil, fmt.Errorf("pgstore: scim tokens: %w", err)
	}
	defer rows.Close()
	var out []directory.StoredToken
	for rows.Next() {
		var t directory.StoredToken
		if err := rows.Scan(&t.ID, &t.OrgID, &t.Hash); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// TouchToken writes at most once a minute: every SCIM request authenticates,
// and a write per request would be a hot row for nothing.
func (s *DirectoryStore) TouchToken(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE scim_tokens SET last_used_at = now()
WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, id)
	return err
}

// --- users ---

const userColumns = `id, org_id, user_name_index, external_id_index, active, COALESCE(user_id::text, ''), sealed, created_at, updated_at`

func scanUser(row interface{ Scan(...any) error }) (directory.StoredUser, error) {
	var u directory.StoredUser
	err := row.Scan(&u.ID, &u.OrgID, &u.UserNameIndex, &u.ExternalIDIndex, &u.Active, &u.UserID, &u.Sealed, &u.Created, &u.Modified)
	return u, err
}

func (s *DirectoryStore) CreateUser(ctx context.Context, u directory.StoredUser) (directory.StoredUser, error) {
	q := `INSERT INTO scim_users (org_id, user_name_index, external_id_index, active, sealed)
VALUES ($1, $2, $3, $4, $5) RETURNING ` + userColumns
	out, err := scanUser(s.db.QueryRowContext(ctx, q, u.OrgID, u.UserNameIndex, u.ExternalIDIndex, u.Active, u.Sealed))
	if uniqueViolation(err) {
		return out, directory.ErrUniqueness
	}
	return out, err
}

func (s *DirectoryStore) User(ctx context.Context, orgID, id string) (directory.StoredUser, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM scim_users WHERE org_id = $1 AND id = $2`, orgID, id))
	return u, notFound(err)
}

func (s *DirectoryStore) UserByPerson(ctx context.Context, orgID, userID string) (directory.StoredUser, error) {
	u, err := scanUser(s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM scim_users WHERE org_id = $1 AND user_id = $2`, orgID, userID))
	return u, notFound(err)
}

// indexWhere turns a query into a fixed clause: the column comes from a closed
// set, never from input.
func indexWhere(q directory.IndexQuery, allowed ...directory.IndexColumn) (string, []any, error) {
	if q.Col == directory.IndexNone {
		return "", nil, nil
	}
	if !slices.Contains(allowed, q.Col) {
		return "", nil, directory.ErrInvalidValue
	}
	return ` AND ` + string(q.Col) + ` = $2`, []any{q.Value}, nil
}

func (s *DirectoryStore) Users(ctx context.Context, orgID string, q directory.IndexQuery, page directory.Page) ([]directory.StoredUser, int, error) {
	where, args, err := indexWhere(q, directory.IndexUserName, directory.IndexExternalID)
	if err != nil {
		return nil, 0, err
	}
	args = append([]any{orgID}, args...)
	n := len(args)
	// #nosec G201 -- %s are the column list constant and indexWhere's allowlisted column; values are bind parameters
	query := fmt.Sprintf(`SELECT %s, count(*) OVER () FROM scim_users WHERE org_id = $1%s
ORDER BY created_at, id LIMIT $%d OFFSET $%d`, userColumns, where, n+1, n+2)
	rows, err := s.db.QueryContext(ctx, query, append(args, page.Count, page.StartIndex-1)...)
	if err != nil {
		return nil, 0, fmt.Errorf("pgstore: scim users: %w", err)
	}
	defer rows.Close()
	var (
		out   []directory.StoredUser
		total int
	)
	for rows.Next() {
		var u directory.StoredUser
		if err := rows.Scan(&u.ID, &u.OrgID, &u.UserNameIndex, &u.ExternalIDIndex, &u.Active, &u.UserID, &u.Sealed, &u.Created, &u.Modified, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(out) == 0 && page.StartIndex > 1 {
		// count(*) OVER () has no row to ride on past the end.
		err = s.db.QueryRowContext(ctx, `SELECT count(*) FROM scim_users WHERE org_id = $1`+where, args...).Scan(&total)
	}
	return out, total, err
}

func (s *DirectoryStore) UpdateUser(ctx context.Context, u directory.StoredUser) (directory.StoredUser, error) {
	q := `UPDATE scim_users SET user_name_index = $3, external_id_index = $4, active = $5, sealed = $6, updated_at = now()
WHERE org_id = $1 AND id = $2 RETURNING ` + userColumns
	out, err := scanUser(s.db.QueryRowContext(ctx, q, u.OrgID, u.ID, u.UserNameIndex, u.ExternalIDIndex, u.Active, u.Sealed))
	if uniqueViolation(err) {
		return out, directory.ErrUniqueness
	}
	return out, notFound(err)
}

func (s *DirectoryStore) DeleteUser(ctx context.Context, orgID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scim_users WHERE org_id = $1 AND id = $2`, orgID, id)
	if err != nil {
		return notFound(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return directory.ErrNotFound
	}
	return nil
}

func (s *DirectoryStore) LinkUser(ctx context.Context, orgID, id, userID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE scim_users SET user_id = $3, updated_at = now() WHERE org_id = $1 AND id = $2 AND user_id IS NULL`, orgID, id, userID)
	if uniqueViolation(err) {
		return false, directory.ErrUniqueness
	}
	if err != nil {
		return false, fmt.Errorf("pgstore: link scim user: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// --- groups ---

const groupColumns = `g.id, g.org_id, g.display_name_index, g.external_id_index, COALESCE(g.role, ''), g.sealed, g.created_at, g.updated_at,
  COALESCE((SELECT array_agg(m.scim_user_id::text ORDER BY m.scim_user_id) FROM scim_group_members m WHERE m.group_id = g.id), '{}')`

func scanGroup(row interface{ Scan(...any) error }, extra ...any) (directory.StoredGroup, error) {
	var (
		g       directory.StoredGroup
		members pq.StringArray
	)
	err := row.Scan(append([]any{&g.ID, &g.OrgID, &g.DisplayNameIndex, &g.ExternalIDIndex, &g.Role, &g.Sealed, &g.Created, &g.Modified, &members}, extra...)...)
	g.Members = []string(members)
	return g, err
}

// addMembers inserts members bound to the group's org; an id outside the org
// (or malformed) makes the whole write invalid, never a silent partial.
func addMembers(ctx context.Context, tx *sql.Tx, orgID, groupID string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	var n int
	err := tx.QueryRowContext(ctx, `
WITH ins AS (
  INSERT INTO scim_group_members (group_id, scim_user_id)
  SELECT g.id, u.id FROM scim_groups g JOIN scim_users u ON u.org_id = g.org_id
  WHERE g.org_id = $1 AND g.id = $2 AND u.id::text = ANY($3)
  ON CONFLICT DO NOTHING RETURNING 1)
SELECT (SELECT count(*) FROM scim_users WHERE org_id = $1 AND id::text = ANY($3))`, orgID, groupID, pq.Array(ids)).Scan(&n)
	if err != nil {
		return err
	}
	if n != len(ids) {
		return directory.ErrInvalidValue
	}
	return nil
}

func (s *DirectoryStore) CreateGroup(ctx context.Context, g directory.StoredGroup) (directory.StoredGroup, error) {
	var out directory.StoredGroup
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var id string
		err := tx.QueryRowContext(ctx, `INSERT INTO scim_groups (org_id, display_name_index, external_id_index, sealed)
VALUES ($1, $2, $3, $4) RETURNING id`, g.OrgID, g.DisplayNameIndex, g.ExternalIDIndex, g.Sealed).Scan(&id)
		if uniqueViolation(err) {
			return directory.ErrUniqueness
		}
		if err != nil {
			return err
		}
		if err := addMembers(ctx, tx, g.OrgID, id, g.Members); err != nil {
			return err
		}
		out, err = scanGroup(tx.QueryRowContext(ctx, `SELECT `+groupColumns+` FROM scim_groups g WHERE g.org_id = $1 AND g.id = $2`, g.OrgID, id))
		return err
	})
	return out, err
}

func (s *DirectoryStore) Group(ctx context.Context, orgID, id string) (directory.StoredGroup, error) {
	g, err := scanGroup(s.db.QueryRowContext(ctx, `SELECT `+groupColumns+` FROM scim_groups g WHERE g.org_id = $1 AND g.id = $2`, orgID, id))
	return g, notFound(err)
}

func (s *DirectoryStore) Groups(ctx context.Context, orgID string, q directory.IndexQuery, page directory.Page) ([]directory.StoredGroup, int, error) {
	where, args, err := indexWhere(q, directory.IndexDisplayName, directory.IndexExternalID)
	if err != nil {
		return nil, 0, err
	}
	args = append([]any{orgID}, args...)
	n := len(args)
	// #nosec G201 -- %s are the column list constant and indexWhere's allowlisted column; values are bind parameters
	query := fmt.Sprintf(`SELECT %s, count(*) OVER () FROM scim_groups g WHERE g.org_id = $1%s
ORDER BY g.created_at, g.id LIMIT $%d OFFSET $%d`, groupColumns, where, n+1, n+2)
	rows, err := s.db.QueryContext(ctx, query, append(args, page.Count, page.StartIndex-1)...)
	if err != nil {
		return nil, 0, fmt.Errorf("pgstore: scim groups: %w", err)
	}
	defer rows.Close()
	var (
		out   []directory.StoredGroup
		total int
	)
	for rows.Next() {
		g, err := scanGroup(rows, &total)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(out) == 0 && page.StartIndex > 1 {
		err = s.db.QueryRowContext(ctx, `SELECT count(*) FROM scim_groups g WHERE g.org_id = $1`+where, args...).Scan(&total)
	}
	return out, total, err
}

func (s *DirectoryStore) UpdateGroup(ctx context.Context, orgID, id string, u directory.GroupUpdate) (directory.StoredGroup, error) {
	var out directory.StoredGroup
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE scim_groups SET updated_at = now() WHERE org_id = $1 AND id = $2`, orgID, id)
		if err != nil {
			return notFound(err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return directory.ErrNotFound
		}
		if a := u.Attrs; a != nil {
			_, err := tx.ExecContext(ctx, `UPDATE scim_groups SET sealed = $3, display_name_index = $4, external_id_index = $5
WHERE org_id = $1 AND id = $2`, orgID, id, a.Sealed, a.DisplayNameIndex, a.ExternalIDIndex)
			if uniqueViolation(err) {
				return directory.ErrUniqueness
			}
			if err != nil {
				return err
			}
		}
		// The group row was bound to orgID above, so its members are too.
		if u.ReplaceMembers {
			if _, err := tx.ExecContext(ctx, `DELETE FROM scim_group_members WHERE group_id = $1`, id); err != nil {
				return err
			}
		}
		if len(u.Remove) > 0 {
			if _, err := tx.ExecContext(ctx, `DELETE FROM scim_group_members WHERE group_id = $1 AND scim_user_id::text = ANY($2)`, id, pq.Array(u.Remove)); err != nil {
				return err
			}
		}
		if err := addMembers(ctx, tx, orgID, id, append(slices.Clone(u.Members), u.Add...)); err != nil {
			return err
		}
		out, err = scanGroup(tx.QueryRowContext(ctx, `SELECT `+groupColumns+` FROM scim_groups g WHERE g.org_id = $1 AND g.id = $2`, orgID, id))
		return err
	})
	return out, err
}

func (s *DirectoryStore) DeleteGroup(ctx context.Context, orgID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scim_groups WHERE org_id = $1 AND id = $2`, orgID, id)
	if err != nil {
		return notFound(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return directory.ErrNotFound
	}
	return nil
}

func (s *DirectoryStore) SetGroupRole(ctx context.Context, orgID, id string, r directory.Role) error {
	res, err := s.db.ExecContext(ctx, `UPDATE scim_groups SET role = NULLIF($3, ''), updated_at = now() WHERE org_id = $1 AND id = $2`, orgID, id, string(r))
	if err != nil {
		return notFound(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return directory.ErrNotFound
	}
	return nil
}

// --- memberships ---

func (s *DirectoryStore) Inputs(ctx context.Context, orgID string, ids []string) ([]directory.Inputs, error) {
	const q = `
SELECT u.id, u.user_id::text, u.active,
       COALESCE(array_agg(g.role) FILTER (WHERE g.role IS NOT NULL), '{}')
FROM scim_users u
LEFT JOIN scim_group_members m ON m.scim_user_id = u.id
LEFT JOIN scim_groups g ON g.id = m.group_id AND g.org_id = $1
WHERE u.org_id = $1 AND u.user_id IS NOT NULL AND ($2::text[] IS NULL OR u.id::text = ANY($2))
GROUP BY u.id`
	var arg any
	if ids != nil {
		arg = pq.Array(ids)
	}
	rows, err := s.db.QueryContext(ctx, q, orgID, arg)
	if err != nil {
		return nil, fmt.Errorf("pgstore: directory inputs: %w", err)
	}
	defer rows.Close()
	var out []directory.Inputs
	for rows.Next() {
		var (
			in    directory.Inputs
			roles pq.StringArray
		)
		if err := rows.Scan(&in.SCIMID, &in.UserID, &in.Active, &roles); err != nil {
			return nil, err
		}
		for _, r := range roles {
			in.GroupRoles = append(in.GroupRoles, directory.Role(r))
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

func (s *DirectoryStore) Memberships(ctx context.Context, orgID string) ([]directory.Membership, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT user_id::text, role, source FROM organization_users WHERE org_id = $1`, orgID)
	if err != nil {
		return nil, fmt.Errorf("pgstore: memberships: %w", err)
	}
	defer rows.Close()
	var out []directory.Membership
	for rows.Next() {
		var m directory.Membership
		if err := rows.Scan(&m.UserID, &m.Role, &m.Source); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *DirectoryStore) Apply(ctx context.Context, orgID string, top directory.Role, changes []directory.MembershipChange) (directory.ApplyResult, error) {
	var res directory.ApplyResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var err error
		res, err = applyChanges(ctx, tx, orgID, top, changes)
		return err
	})
	return res, err
}

// applyChanges runs under a lock on the org's top-role rows, so two writers
// cannot each remove one of the last two owners.
func applyChanges(ctx context.Context, tx *sql.Tx, orgID string, top directory.Role, changes []directory.MembershipChange) (directory.ApplyResult, error) {
	var res directory.ApplyResult
	rows, err := tx.QueryContext(ctx, `SELECT user_id::text FROM organization_users WHERE org_id = $1 AND role = $2 FOR UPDATE`, orgID, string(top))
	if err != nil {
		return res, fmt.Errorf("pgstore: lock owners: %w", err)
	}
	var holders []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return res, err
		}
		holders = append(holders, id)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	run, held := directory.Guard(top, holders, changes)
	res.Held = held
	for _, c := range run {
		a, ok, err := applyOne(ctx, tx, orgID, c)
		if err != nil {
			return res, err
		}
		if ok {
			res.Applied = append(res.Applied, a)
		}
	}
	return res, nil
}

func applyOne(ctx context.Context, tx *sql.Tx, orgID string, c directory.MembershipChange) (directory.Applied, bool, error) {
	a := directory.Applied{MembershipChange: c}
	var (
		from    sql.NullString
		subject string
	)
	err := tx.QueryRowContext(ctx, `
SELECT ou.role, u.subject FROM users u
LEFT JOIN organization_users ou ON ou.user_id = u.id AND ou.org_id = $1
WHERE u.id = $2`, orgID, c.UserID).Scan(&from, &subject)
	if err != nil {
		return a, false, fmt.Errorf("pgstore: read membership: %w", err)
	}
	a.From, a.Subject = directory.Role(from.String), subject
	switch c.Op {
	case directory.OpUpsert:
		res, err := tx.ExecContext(ctx, `
INSERT INTO organization_users (org_id, user_id, role, source) VALUES ($1, $2, $3, 'scim')
ON CONFLICT (org_id, user_id) DO UPDATE SET role = EXCLUDED.role, source = 'scim'
WHERE organization_users.role <> EXCLUDED.role OR organization_users.source <> 'scim'`, orgID, c.UserID, string(c.Role))
		if err != nil {
			return a, false, fmt.Errorf("pgstore: write membership: %w", err)
		}
		n, _ := res.RowsAffected()
		return a, n > 0, nil
	case directory.OpSetRole:
		// Reported even when the role is unchanged: the caller tells "not a
		// member" from "already that role" by whether this applied.
		if !from.Valid {
			return a, false, nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE organization_users SET role = $3 WHERE org_id = $1 AND user_id = $2`, orgID, c.UserID, string(c.Role)); err != nil {
			return a, false, fmt.Errorf("pgstore: set role: %w", err)
		}
		return a, true, nil
	case directory.OpSuspend, directory.OpRemove:
		if !from.Valid {
			return a, false, nil
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM organization_users WHERE org_id = $1 AND user_id = $2`, orgID, c.UserID); err != nil {
			return a, false, fmt.Errorf("pgstore: delete membership: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE org_id = $1 AND subject = $2`, orgID, subject); err != nil {
			return a, false, fmt.Errorf("pgstore: end sessions: %w", err)
		}
		// Suspension revokes PATs too: the PAT lookup never reads membership,
		// so a token outliving the row would keep a suspended person in.
		if _, err := tx.ExecContext(ctx, `UPDATE personal_access_tokens SET revoked_at = now() WHERE org_id = $1 AND user_id = $2 AND revoked_at IS NULL`, orgID, c.UserID); err != nil {
			return a, false, fmt.Errorf("pgstore: revoke tokens: %w", err)
		}
		return a, true, nil
	}
	return a, false, fmt.Errorf("pgstore: unknown membership op %q", c.Op)
}

func (s *DirectoryStore) SetMode(ctx context.Context, orgID string, from, to directory.Mode, top directory.Role, plan []directory.MembershipChange) (directory.ApplyResult, error) {
	var res directory.ApplyResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		cur, err := settingsOf(ctx, tx, orgID, ` FOR UPDATE`)
		if err != nil {
			return err
		}
		if cur.Mode != from {
			return directory.ErrStalePreview
		}
		// The service made the row (Service.orgKey) before calling.
		r, err := tx.ExecContext(ctx, `UPDATE org_directories SET mode = $2, updated_at = now() WHERE org_id = $1`, orgID, string(to))
		if err != nil {
			return err
		}
		if n, _ := r.RowsAffected(); n == 0 {
			return directory.ErrNotFound
		}
		if to != directory.ModeSCIM {
			_, err := tx.ExecContext(ctx, `UPDATE organization_users SET source = 'local' WHERE org_id = $1 AND source = 'scim'`, orgID)
			return err
		}
		if res, err = applyChanges(ctx, tx, orgID, top, plan); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE organization_users SET source = 'scim' WHERE org_id = $1`, orgID); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `
UPDATE org_invites i SET revoked_at = now()
WHERE i.org_id = $1 AND i.revoked_at IS NULL AND i.expires_at > now()
  AND NOT EXISTS (SELECT 1 FROM org_invite_parties p WHERE p.invite_id = i.id AND p.accepted_at IS NOT NULL)`, orgID)
		return err
	})
	return res, err
}

func (s *DirectoryStore) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

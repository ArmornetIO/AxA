package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/ArmornetIO/axa/enroll"
)

// EnrollmentStore keeps enrollments in client_enrollments. Sealed is opaque here;
// enroll seals it with the host's ConfigSealer.
type EnrollmentStore struct {
	db *sql.DB
}

func NewEnrollmentStore(db *sql.DB) *EnrollmentStore { return &EnrollmentStore{db: db} }

var _ enroll.Store = (*EnrollmentStore)(nil)

// Insert sweeps expired rows on the way in: the table only grows through here,
// so no separate sweeper is needed to keep it bounded.
func (s *EnrollmentStore) Insert(ctx context.Context, r enroll.Row) error {
	const q = `
WITH swept AS (DELETE FROM client_enrollments WHERE expires_at < now())
INSERT INTO client_enrollments (id, user_code, sealed, expires_at) VALUES ($1, $2, $3, $4)`
	if _, err := s.db.ExecContext(ctx, q, r.ID, r.UserCode, r.Sealed, r.ExpiresAt); err != nil {
		return fmt.Errorf("pgstore: insert enrollment: %w", err)
	}
	return nil
}

func (s *EnrollmentStore) Pending(ctx context.Context, userCode string) ([]byte, bool, error) {
	const q = `
SELECT sealed FROM client_enrollments
WHERE user_code = $1 AND org_id IS NULL AND expires_at > now()`
	var sealed []byte
	err := s.db.QueryRowContext(ctx, q, userCode).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("pgstore: read enrollment: %w", err)
	}
	return sealed, true, nil
}

// Approve matches only org_id IS NULL, so a second approver finds nothing.
func (s *EnrollmentStore) Approve(ctx context.Context, userCode, orgID string, sealed []byte) (bool, error) {
	const q = `
UPDATE client_enrollments SET org_id = $2, sealed = $3
WHERE user_code = $1 AND org_id IS NULL AND expires_at > now()`
	res, err := s.db.ExecContext(ctx, q, userCode, orgID, sealed)
	if err != nil {
		return false, fmt.Errorf("pgstore: approve enrollment: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Claim's DELETE ... RETURNING hands the credentials out exactly once.
func (s *EnrollmentStore) Claim(ctx context.Context, id string) ([]byte, enroll.ClaimState, error) {
	const claim = `
DELETE FROM client_enrollments
WHERE id = $1 AND org_id IS NOT NULL AND expires_at > now()
RETURNING sealed`
	var sealed []byte
	err := s.db.QueryRowContext(ctx, claim, id).Scan(&sealed)
	if err == nil {
		return sealed, enroll.Claimed, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, enroll.Gone, fmt.Errorf("pgstore: claim enrollment: %w", err)
	}
	const pending = `SELECT EXISTS (SELECT 1 FROM client_enrollments WHERE id = $1 AND expires_at > now())`
	var waiting bool
	if err := s.db.QueryRowContext(ctx, pending, id).Scan(&waiting); err != nil {
		return nil, enroll.Gone, fmt.Errorf("pgstore: read enrollment: %w", err)
	}
	if waiting {
		return nil, enroll.Pending, nil
	}
	return nil, enroll.Gone, nil
}

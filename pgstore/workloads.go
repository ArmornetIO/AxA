package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/ArmornetIO/axa/clients"
)

// WorkloadStore is clients.WorkloadStore over `agent_workload_bindings`,
// `agent_client_secret_off` and `org_agent_signin`.
type WorkloadStore struct {
	db *sql.DB
}

func NewWorkloadStore(db *sql.DB) *WorkloadStore { return &WorkloadStore{db: db} }

var _ clients.WorkloadStore = (*WorkloadStore)(nil)

const bindingColumns = `id::text, org_id, client_id, connector_id, subject, audience, COALESCE(created_by::text, ''), created_at`

func scanBinding(row interface{ Scan(...any) error }) (clients.WorkloadBinding, error) {
	var b clients.WorkloadBinding
	return b, row.Scan(&b.ID, &b.OrgID, &b.ClientID, &b.ConnectorID, &b.Subject, &b.Audience, &b.CreatedBy, &b.CreatedAt)
}

func (s *WorkloadStore) ListBindings(ctx context.Context, orgID, clientID string) ([]clients.WorkloadBinding, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+bindingColumns+`
FROM agent_workload_bindings WHERE org_id = $1 AND client_id = $2 ORDER BY created_at, id`, orgID, clientID)
	if err != nil {
		return nil, fmt.Errorf("pgstore: list workload bindings: %w", err)
	}
	defer rows.Close()
	out := []clients.WorkloadBinding{}
	for rows.Next() {
		b, err := scanBinding(rows)
		if err != nil {
			return nil, fmt.Errorf("pgstore: scan workload binding: %w", err)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *WorkloadStore) CreateBinding(ctx context.Context, b clients.WorkloadBinding) (clients.WorkloadBinding, error) {
	// Ownership is checked in the INSERT itself: zero rows means the client is
	// not this org's (no registry row), or the connector is not an OIDC
	// connector of this org (another org's, a global one with org_id '', a
	// non-OIDC one, or none). The caller cannot tell which, so another org's
	// ids cannot be probed. A global connector is refused because every user of
	// that shared IdP could otherwise mint a matching token.
	const q = `
INSERT INTO agent_workload_bindings (org_id, client_id, connector_id, subject, audience, created_by)
SELECT $1::text, $2::text, $3::text, $4::text, $5::text, $6::uuid
WHERE EXISTS (SELECT 1 FROM connectors WHERE id = $3 AND org_id = $1 AND type = 'oidc')
  AND EXISTS (SELECT 1 FROM agent_client_registry WHERE client_id = $2 AND org_id = $1)
RETURNING ` + bindingColumns
	got, err := scanBinding(s.db.QueryRowContext(ctx, q, b.OrgID, b.ClientID, b.ConnectorID, b.Subject, b.Audience, nullString(b.CreatedBy)))
	var pqErr *pq.Error
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return clients.WorkloadBinding{}, clients.ErrConnectorNotOwned
	case errors.As(err, &pqErr) && pqErr.Code == "23505":
		return clients.WorkloadBinding{}, clients.ErrWorkloadBindingExists
	case err != nil:
		return clients.WorkloadBinding{}, fmt.Errorf("pgstore: create workload binding: %w", err)
	}
	return got, nil
}

// DeleteBinding is bound to the client the route named as well as the
// org, so one client's route cannot delete another's binding by id.
func (s *WorkloadStore) DeleteBinding(ctx context.Context, orgID, clientID, id string) error {
	// The id comes from a route path; anything that is not a uuid would be a
	// cast error, when it can only name no binding.
	if uuid.Validate(id) != nil {
		return clients.ErrWorkloadBindingNotFound
	}
	var gone string
	err := s.db.QueryRowContext(ctx, `DELETE FROM agent_workload_bindings WHERE id = $1 AND client_id = $2 AND org_id = $3 RETURNING id::text`, id, clientID, orgID).Scan(&gone)
	if errors.Is(err, sql.ErrNoRows) {
		return clients.ErrWorkloadBindingNotFound
	}
	if err != nil {
		return fmt.Errorf("pgstore: delete workload binding: %w", err)
	}
	return nil
}

func (s *WorkloadStore) Binding(ctx context.Context, connectorID, subject string) (clients.WorkloadBinding, error) {
	b, err := scanBinding(s.db.QueryRowContext(ctx, `SELECT `+bindingColumns+`
FROM agent_workload_bindings WHERE connector_id = $1 AND subject = $2`, connectorID, subject))
	if errors.Is(err, sql.ErrNoRows) {
		return clients.WorkloadBinding{}, clients.ErrWorkloadBindingNotFound
	}
	if err != nil {
		return clients.WorkloadBinding{}, fmt.Errorf("pgstore: workload binding lookup: %w", err)
	}
	return b, nil
}

func (s *WorkloadStore) SetSecretSignIn(ctx context.Context, orgID, clientID, userID string, on bool) error {
	var err error
	if on {
		_, err = s.db.ExecContext(ctx, `DELETE FROM agent_client_secret_off WHERE client_id = $1 AND org_id = $2`, clientID, orgID)
	} else {
		// Turning it off twice keeps the first record of who discarded the secret.
		_, err = s.db.ExecContext(ctx, `INSERT INTO agent_client_secret_off (client_id, org_id, disabled_by) VALUES ($1, $2, $3) ON CONFLICT (client_id) DO NOTHING`, clientID, orgID, nullString(userID))
	}
	if err != nil {
		return fmt.Errorf("pgstore: set secret sign-in: %w", err)
	}
	return nil
}

func (s *WorkloadStore) SecretSignIn(ctx context.Context, orgID, clientID string) (bool, error) {
	var on bool
	if err := s.db.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM agent_client_secret_off WHERE client_id = $1 AND org_id = $2)`, clientID, orgID).Scan(&on); err != nil {
		return false, fmt.Errorf("pgstore: secret sign-in state: %w", err)
	}
	return on, nil
}

func (s *WorkloadStore) TokenTTL(ctx context.Context, orgID string) (time.Duration, error) {
	var secs int64
	err := s.db.QueryRowContext(ctx, `SELECT workload_token_ttl_seconds FROM org_agent_signin WHERE org_id = $1`, orgID).Scan(&secs)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("pgstore: workload token ttl: %w", err)
	}
	return time.Duration(secs) * time.Second, nil
}

// SetTokenTTL stores whole seconds; a positive ttl under one second becomes 0,
// which the table's CHECK refuses.
func (s *WorkloadStore) SetTokenTTL(ctx context.Context, orgID, userID string, ttl time.Duration) error {
	if ttl <= 0 {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM org_agent_signin WHERE org_id = $1`, orgID); err != nil {
			return fmt.Errorf("pgstore: clear workload token ttl: %w", err)
		}
		return nil
	}
	const q = `
INSERT INTO org_agent_signin (org_id, workload_token_ttl_seconds, updated_by, updated_at)
VALUES ($1, $2, $3, now())
ON CONFLICT (org_id) DO UPDATE
SET workload_token_ttl_seconds = EXCLUDED.workload_token_ttl_seconds,
    updated_by = EXCLUDED.updated_by, updated_at = EXCLUDED.updated_at`
	if _, err := s.db.ExecContext(ctx, q, orgID, int64(ttl/time.Second), nullString(userID)); err != nil {
		return fmt.Errorf("pgstore: set workload token ttl: %w", err)
	}
	return nil
}

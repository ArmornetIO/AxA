package pgstore

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/clients"
)

// ClientRegistry is clients.Registry over `agent_client_registry`.
type ClientRegistry struct {
	db *sql.DB
}

func NewClientRegistry(db *sql.DB) *ClientRegistry { return &ClientRegistry{db: db} }

var _ clients.Registry = (*ClientRegistry)(nil)

// Record refuses a client id that does not name orgID: the id and the row are
// two statements of one fact and must never disagree.
func (r *ClientRegistry) Record(ctx context.Context, clientID, orgID, issuedBy string) error {
	if !authn.AgentOfOrg(clientID, orgID) {
		return fmt.Errorf("pgstore: client %q is not an agent client of org %q", clientID, orgID)
	}
	// A conflict keeps the stored org: a client never changes org, and a
	// second writer naming another one must not move it.
	const q = `
INSERT INTO agent_client_registry (client_id, org_id, issued_by, issued_at)
VALUES ($1, $2, $3, now())
ON CONFLICT (client_id) DO UPDATE
SET issued_by = EXCLUDED.issued_by, issued_at = EXCLUDED.issued_at
WHERE agent_client_registry.org_id = EXCLUDED.org_id`
	if _, err := r.db.ExecContext(ctx, q, clientID, orgID, nullString(issuedBy)); err != nil {
		return fmt.Errorf("pgstore: record agent client: %w", err)
	}
	return nil
}

func (r *ClientRegistry) InOrg(ctx context.Context, clientID, orgID string) (bool, error) {
	var in bool
	const q = `SELECT EXISTS (SELECT 1 FROM agent_client_registry WHERE client_id = $1 AND org_id = $2)`
	if err := r.db.QueryRowContext(ctx, q, clientID, orgID).Scan(&in); err != nil {
		return false, fmt.Errorf("pgstore: look up agent client: %w", err)
	}
	return in, nil
}

func (r *ClientRegistry) Issuers(ctx context.Context, orgID string) (map[string]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT client_id, COALESCE(issued_by::text, '') FROM agent_client_registry WHERE org_id = $1`, orgID)
	if err != nil {
		return nil, fmt.Errorf("pgstore: list agent clients: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, by string
		if err := rows.Scan(&id, &by); err != nil {
			return nil, fmt.Errorf("pgstore: scan agent client: %w", err)
		}
		out[id] = by
	}
	return out, rows.Err()
}

// Forget removes everything that hangs off the client: its workload bindings
// and secret-off marker go with its registry row, or a later client minted
// under the same id would inherit a way to sign in.
func (r *ClientRegistry) Forget(ctx context.Context, clientID string) error {
	const q = `
WITH b AS (DELETE FROM agent_workload_bindings WHERE client_id = $1),
     o AS (DELETE FROM agent_client_secret_off WHERE client_id = $1)
DELETE FROM agent_client_registry WHERE client_id = $1`
	if _, err := r.db.ExecContext(ctx, q, clientID); err != nil {
		return fmt.Errorf("pgstore: forget agent client: %w", err)
	}
	return nil
}

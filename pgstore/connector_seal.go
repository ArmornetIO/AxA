package pgstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/ArmornetIO/axa"
)

// SealConnectors seals every connector config written before sealing was on,
// and returns how many it sealed. Connectors are written once at setup, so
// sealing on write alone would leave their upstream credentials in cleartext
// for good. It sweeps every org, which Dex's storage (scoped to one org)
// cannot. Call it before Dex starts: a sealer that refuses cleartext would
// otherwise fail the first read of an old row.
//
// isSealed reports whether a value already carries the sealer's framing; the
// seam cannot tell, and sealing twice would lose the row. A row that fails
// does not stop the sweep; every failure comes back joined.
func (s *OrgStore) SealConnectors(ctx context.Context, sealer axa.ConfigSealer, isSealed func([]byte) bool) (int, error) {
	if sealer == nil {
		return 0, nil
	}
	todo, err := s.unsealedConnectors(ctx, isSealed)
	if err != nil {
		return 0, err
	}
	sealed, errs := 0, []error{}
	for id, clear := range todo {
		if err := s.sealConnector(ctx, sealer, id, clear); err != nil {
			errs = append(errs, err)
			continue
		}
		sealed++
	}
	return sealed, errors.Join(errs...)
}

func (s *OrgStore) unsealedConnectors(ctx context.Context, isSealed func([]byte) bool) (map[string][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, config FROM connectors`)
	if err != nil {
		return nil, fmt.Errorf("pgstore: list connector configs: %w", err)
	}
	defer rows.Close()

	todo := map[string][]byte{}
	for rows.Next() {
		var id string
		var config []byte
		if err := rows.Scan(&id, &config); err != nil {
			return nil, fmt.Errorf("pgstore: scan connector config: %w", err)
		}
		if len(config) > 0 && !isSealed(config) {
			todo[id] = config
		}
	}
	return todo, rows.Err()
}

// sealConnector writes only if the row still holds the cleartext it read, so
// a writer that changed it meanwhile is not overwritten.
func (s *OrgStore) sealConnector(ctx context.Context, sealer axa.ConfigSealer, id string, clear []byte) error {
	ct, err := sealer.Seal(clear)
	if err != nil {
		return fmt.Errorf("pgstore: seal connector %s: %w", id, err)
	}
	const q = `UPDATE connectors SET config = $1 WHERE id = $2 AND config = $3`
	res, err := s.db.ExecContext(ctx, q, ct, id, clear)
	if err != nil {
		return fmt.Errorf("pgstore: seal connector %s: %w", id, err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return fmt.Errorf("pgstore: seal connector %s: changed while sealing, left as is", id)
	}
	return nil
}

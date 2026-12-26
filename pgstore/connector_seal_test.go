package pgstore

import (
	"bytes"
	"context"
	"testing"
)

type prefixSealer struct{}

func (prefixSealer) Seal(p []byte) ([]byte, error) { return append([]byte("sealed:"), p...), nil }
func (prefixSealer) Open(s []byte) ([]byte, error) {
	return bytes.TrimPrefix(s, []byte("sealed:")), nil
}

func isPrefixSealed(b []byte) bool { return bytes.HasPrefix(b, []byte("sealed:")) }

// Old rows of every org are sealed once; sealed and empty rows are left alone,
// so the sweep is safe on every boot.
func TestSealConnectorsSealsOnlyCleartext(t *testing.T) {
	f := newDirFixture(t)
	ctx, s := context.Background(), NewOrgStore(f.db)
	clear, done, empty := f.connector(f.orgA, "oidc"), f.connector(f.orgB, "oidc"), f.connector(f.orgA, "saml")
	f.exec(`UPDATE connectors SET config = $1 WHERE id = $2`, []byte(`{"secret":"x"}`), clear)
	f.exec(`UPDATE connectors SET config = $1 WHERE id = $2`, []byte(`sealed:{"secret":"y"}`), done)

	if _, err := s.SealConnectors(ctx, prefixSealer{}, isPrefixSealed); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{clear: `sealed:{"secret":"x"}`, done: `sealed:{"secret":"y"}`, empty: ``} {
		var got []byte
		if err := f.db.QueryRow(`SELECT config FROM connectors WHERE id = $1`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("%s: config %q, want %q", id, got, want)
		}
	}
	if n, err := s.SealConnectors(ctx, nil, isPrefixSealed); n != 0 || err != nil {
		t.Errorf("no sealer: %d, %v; want nothing done", n, err)
	}
}

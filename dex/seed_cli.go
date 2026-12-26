package dex

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"

	"github.com/ArmornetIO/axa"
	dexstorage "github.com/ArmornetIO/axa/internal/dex/storage"
)

// CLIClientSeeder registers the host's command-line client, which signs a
// HUMAN in by device grant (RFC 8628); agents are MACHINES on client
// credentials. It runs in production: the client is PUBLIC (a shipped binary
// keeps no secret; the human approval protects it). Never add a fixed secret.
type CLIClientSeeder struct {
	// ID is the client id the host's CLI signs in as. Required.
	ID string
	// Title is shown on the approval page.
	Title string
}

func (CLIClientSeeder) Name() string { return "cli-client" }

func (s CLIClientSeeder) Seed(ctx context.Context, b axa.Broker) error {
	if s.ID == "" {
		return errors.New("dex: CLIClientSeeder needs an ID")
	}
	bk, ok := b.(*broker)
	if !ok {
		return fmt.Errorf("dex: CLIClientSeeder requires *broker, got %T", b)
	}

	secret, err := randomSecret()
	if err != nil {
		return fmt.Errorf("dex: seed cli client: %w", err)
	}

	cl := dexstorage.Client{
		ID:     s.ID,
		Name:   s.Title,
		Public: true,
		// Dex's storage validates this column as non-empty even for a public client;
		// see randomSecret for why it is random rather than fixed.
		Secret: secret,
		// Dex's storage validates a minimum length here too, so it cannot be
		// empty even though a CLI never renders a logo.
		LogoURL: placeholderLogo,
		// No RedirectURIs: the device grant lands on the server's own page.
	}

	err = bk.stor.CreateClient(ctx, cl)
	switch {
	case errors.Is(err, dexstorage.ErrAlreadyExists):
		slog.DebugContext(ctx, "dex: cli client already present, skipping seed", "client_id", s.ID)
		return nil
	case err != nil:
		return fmt.Errorf("dex: seed cli client: %w", err)
	}

	slog.InfoContext(ctx, "dex: seeded cli client", "client_id", s.ID, "public", true)
	return nil
}

// placeholderLogo satisfies Dex's storage, which refuses a client with no
// logo, for clients nobody renders one for.
const placeholderLogo = "https://placeholder.invalid/logo.png"

// randomSecret fills the storage layer's mandatory-but-unused secret column.
// Random rather than fixed so it can never become a de facto shared credential.
func randomSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate client secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

package dex

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/ArmornetIO/axa"
	dexstorage "github.com/ArmornetIO/axa/internal/dex/storage"
)

// BFFClientSeeder upserts the host's own confidential client, the one its
// server signs browsers in with, on every start so the stored secret matches
// the configured one; drift meant 502s on callback.
type BFFClientSeeder struct {
	// ID is the client id the host's server presents. Required.
	ID string
	// Title is shown on the consent screen.
	Title string
	// Secret is plaintext; Dex hashes it on write.
	Secret string
	// RedirectURI must match identity.redirect_uri in the server config.
	RedirectURI string
	// ExtraRedirectURIs are further callbacks on the host's own origin, for a
	// flow that finishes somewhere other than the SPA (the access hand-off).
	ExtraRedirectURIs []string
}

func (s *BFFClientSeeder) redirectURIs() []string {
	return append([]string{s.RedirectURI}, s.ExtraRedirectURIs...)
}

func (s *BFFClientSeeder) Name() string { return "bff-oauth2-client" }

func (s *BFFClientSeeder) Seed(ctx context.Context, b axa.Broker) error {
	if s.Secret == "" {
		slog.WarnContext(ctx, "dex: BFF client not seeded: no client secret is configured")
		return nil
	}
	if s.ID == "" {
		return errors.New("dex: BFFClientSeeder needs an ID")
	}

	bk, ok := b.(*broker)
	if !ok {
		return fmt.Errorf("dex: BFFClientSeeder requires *broker, got %T", b)
	}

	cl := dexstorage.Client{
		ID:           s.ID,
		Secret:       s.Secret,
		Name:         s.Title,
		LogoURL:      placeholderLogo,
		RedirectURIs: s.redirectURIs(),
		Public:       false,
	}

	err := bk.stor.CreateClient(ctx, cl)
	if err == nil {
		slog.InfoContext(ctx, "dex: seeded BFF oauth2 client", "redirect_uri", s.RedirectURI)
		return nil
	}
	if !errors.Is(err, dexstorage.ErrAlreadyExists) {
		return fmt.Errorf("dex: create BFF client: %w", err)
	}

	// Exists: resync to the env var, or the seed and k8s secret drift apart.
	if err := bk.stor.UpdateClient(ctx, s.ID, func(old dexstorage.Client) (dexstorage.Client, error) {
		old.Secret = s.Secret
		old.RedirectURIs = s.redirectURIs()
		if old.LogoURL == "" {
			old.LogoURL = cl.LogoURL
		}
		return old, nil
	}); err != nil {
		return fmt.Errorf("dex: update BFF client: %w", err)
	}
	slog.InfoContext(ctx, "dex: synchronized BFF oauth2 client", "redirect_uri", s.RedirectURI)
	return nil
}

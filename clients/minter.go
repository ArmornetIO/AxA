// Package clients manages the OAuth2 clients agents sign in with: minting,
// revoking and rotating them inside one org. Every host route, enrollment
// approval and background minter goes through Minter, so the org binding is
// checked in one place.
package clients

import (
	"cmp"
	"context"
	"errors"
	"log/slog"

	"github.com/google/uuid"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/authn"
)

// ErrGrant reports that the client was created but the host's grant was not,
// and the client was deleted again. Nothing was minted.
var ErrGrant = errors.New("clients: authorization grant failed")

// ErrRegistry reports that the client was created but its org could not be
// recorded, so the client was removed again.
var ErrRegistry = errors.New("clients: client could not be recorded")

// ErrAgentID reports an org and agent id that do not make a client id.
var ErrAgentID = errors.New("clients: not a valid org and agent id")

// Grants is the host's permission write for a new client.
type Grants interface {
	OnAgentClientCreated(ctx context.Context, orgID, agentID string) error
	OnAgentClientDeleted(ctx context.Context, orgID, agentID string)
}

// Registry records which org each client belongs to and who issued it
// (pgstore.ClientRegistry).
type Registry interface {
	// Record sets the client's org and issuer, replacing an earlier issuer.
	Record(ctx context.Context, clientID, orgID, issuedBy string) error
	InOrg(ctx context.Context, clientID, orgID string) (bool, error)
	// Issuers maps each of the org's client ids to its issuer, "" when unknown.
	Issuers(ctx context.Context, orgID string) (map[string]string, error)
	Forget(ctx context.Context, clientID string) error
}

// Minter manages agent clients. Grants nil skips the grant, as in a host
// without an authorization graph.
type Minter struct {
	Clients  axa.ClientStore
	Registry Registry
	Grants   Grants
	// LogoURL is shown on the broker's consent screen for these clients.
	LogoURL string
}

// Client is one of an org's agent clients and who issued its current secret.
type Client struct {
	axa.Client
	IssuedBy string
}

// Mint creates an agent client in orgID with no recorded issuer: enrollment
// and background minters have no person to name.
func (m Minter) Mint(ctx context.Context, orgID, name string) (axa.Credentials, error) {
	return m.MintBy(ctx, orgID, name, "")
}

// MintBy creates an agent client in orgID. The id is "agent:<org>:<uuid>",
// which ties the credential to its org everywhere a token is checked.
func (m Minter) MintBy(ctx context.Context, orgID, name, issuedBy string) (axa.Credentials, error) {
	return m.MintAs(ctx, orgID, uuid.New().String(), name, issuedBy)
}

// MintAs is MintBy for a host that derives the agent id itself, so a second
// mint of the same thing collides (axa.ErrClientExists) instead of duplicating.
func (m Minter) MintAs(ctx context.Context, orgID, agentID, name, issuedBy string) (axa.Credentials, error) {
	clientID := authn.NewAgentClientID(orgID, agentID)
	if !authn.AgentOfOrg(clientID, orgID) {
		return axa.Credentials{}, ErrAgentID
	}
	// Dex's storage requires a name; an agent is addressed by its id, so the id
	// is the only honest default.
	secret, err := m.Clients.Create(ctx, axa.Client{ID: clientID, Name: cmp.Or(name, clientID), LogoURL: m.LogoURL})
	if err != nil {
		return axa.Credentials{}, err
	}
	// The registry and the grant are separate writes from the client row, so a
	// failure is compensated by deleting the client: otherwise the org holds a
	// credential nothing can manage. The secret has not been shown to anyone.
	// Each returns its sentinel bare and logs the cause here, the one place
	// that has it.
	if err := m.Registry.Record(ctx, clientID, orgID, issuedBy); err != nil {
		slog.ErrorContext(ctx, "clients: client not recorded", "client_id", clientID, "err", err)
		m.undo(ctx, clientID)
		return axa.Credentials{}, ErrRegistry
	}
	if m.Grants != nil {
		if err := m.Grants.OnAgentClientCreated(ctx, orgID, agentID); err != nil {
			slog.ErrorContext(ctx, "clients: grant not written", "client_id", clientID, "err", err)
			m.undo(ctx, clientID)
			return axa.Credentials{}, ErrGrant
		}
	}
	return axa.Credentials{ClientID: clientID, ClientSecret: secret}, nil
}

func (m Minter) undo(ctx context.Context, clientID string) {
	if err := m.Clients.Delete(ctx, clientID); err != nil {
		slog.ErrorContext(ctx, "clients: compensating delete failed", "client_id", clientID, "err", err)
	}
	if err := m.Registry.Forget(ctx, clientID); err != nil {
		slog.ErrorContext(ctx, "clients: compensating forget failed", "client_id", clientID, "err", err)
	}
}

// owned answers axa.ErrClientNotFound for a client of another org, so a
// caller cannot tell it from one that does not exist. The broker's storage
// has no org of its own: this is the check before every call into it.
func (m Minter) owned(ctx context.Context, orgID, clientID string) error {
	if !authn.AgentOfOrg(clientID, orgID) {
		return axa.ErrClientNotFound
	}
	in, err := m.Registry.InOrg(ctx, clientID, orgID)
	if err != nil {
		return err
	}
	if !in {
		return axa.ErrClientNotFound
	}
	return nil
}

// Revoke deletes a client by the id its minter was handed back: enrollment
// undoing a mint, a sandbox ending its run. The org is the one the id names,
// and the registry must still agree.
func (m Minter) Revoke(ctx context.Context, clientID string) error {
	orgID, _, ok := authn.ParseAgentClientID(clientID)
	if !ok {
		return axa.ErrClientNotFound
	}
	return m.RevokeIn(ctx, orgID, clientID)
}

// RevokeIn deletes one of orgID's clients, its registry row and its grant. It
// is the form for a caller acting in an org: a route, with the org from the
// caller and never from the id.
func (m Minter) RevokeIn(ctx context.Context, orgID, clientID string) error {
	if err := m.owned(ctx, orgID, clientID); err != nil {
		return err
	}
	if err := m.Clients.Delete(ctx, clientID); err != nil {
		return err
	}
	if err := m.Registry.Forget(ctx, clientID); err != nil {
		slog.ErrorContext(ctx, "clients: registry row outlived its client", "client_id", clientID, "err", err)
	}
	if m.Grants != nil {
		if _, agentID, ok := authn.ParseAgentClientID(clientID); ok {
			m.Grants.OnAgentClientDeleted(ctx, orgID, agentID)
		}
	}
	return nil
}

// Rotate replaces the secret of one of orgID's clients and records who did.
// The old secret stops signing in at once.
func (m Minter) Rotate(ctx context.Context, orgID, clientID, issuedBy string) (secret string, err error) {
	if err := m.owned(ctx, orgID, clientID); err != nil {
		return "", err
	}
	secret, err = m.Clients.RotateSecret(ctx, clientID)
	if err != nil {
		return "", err
	}
	// The new secret works whether or not this lands; a miss costs attribution.
	if err := m.Registry.Record(ctx, clientID, orgID, issuedBy); err != nil {
		slog.WarnContext(ctx, "clients: issuer not recorded", "client_id", clientID, "err", err)
	}
	return secret, nil
}

// DiscardSecret replaces the secret of one of orgID's clients with one nobody
// is shown, so the client can only sign in another way.
func (m Minter) DiscardSecret(ctx context.Context, orgID, clientID string) error {
	if err := m.owned(ctx, orgID, clientID); err != nil {
		return err
	}
	_, err := m.Clients.RotateSecret(ctx, clientID)
	return err
}

func (m Minter) Get(ctx context.Context, orgID, clientID string) (axa.Client, error) {
	if err := m.owned(ctx, orgID, clientID); err != nil {
		return axa.Client{}, err
	}
	return m.Clients.Get(ctx, clientID)
}

// Rename changes only the name. ClientStore.Update replaces every mutable
// field, so it starts from the stored client: a client built from a request
// would blank its redirects and could be made public, which needs no secret.
func (m Minter) Rename(ctx context.Context, orgID, clientID, name string) (axa.Client, error) {
	c, err := m.Get(ctx, orgID, clientID)
	if err != nil {
		return axa.Client{}, err
	}
	c.Name = name
	return c, m.Clients.Update(ctx, c)
}

// List returns orgID's registered clients.
func (m Minter) List(ctx context.Context, orgID string) ([]Client, error) {
	issuers, err := m.Registry.Issuers(ctx, orgID)
	if err != nil {
		return nil, err
	}
	all, err := m.Clients.List(ctx)
	if err != nil {
		return nil, err
	}
	out := []Client{}
	for _, c := range all {
		if issuer, ok := issuers[c.ID]; ok && authn.AgentOfOrg(c.ID, orgID) {
			out = append(out, Client{Client: c, IssuedBy: issuer})
		}
	}
	return out, nil
}

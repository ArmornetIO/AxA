package directory

import (
	"context"
	"strings"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/authn/secrethash"
)

// MintSCIMToken returns the org's directory token, shown once, and revokes any
// live one. It names the org; a SCIM URL never does.
func (s *Service) MintSCIMToken(ctx context.Context, orgID string) (string, error) {
	tok, err := authn.GenerateToken(authn.TokenPrefixSCIM)
	if err != nil {
		return "", err
	}
	hash, err := secrethash.HashToken(tok, secrethash.DefaultArgon2Params())
	if err != nil {
		return "", err
	}
	if err := s.cfg.Store.PutToken(ctx, orgID, authn.TokenPrefix(tok), hash); err != nil {
		return "", err
	}
	s.emit(ctx, ChangeSCIMTokenMinted, orgID, "")
	return tok, nil
}

func (s *Service) RevokeSCIMToken(ctx context.Context, orgID string) error {
	if err := s.cfg.Store.RevokeToken(ctx, orgID); err != nil {
		return err
	}
	s.emit(ctx, ChangeSCIMTokenRevoked, orgID, "")
	return nil
}

func (s *Service) SCIMTokenStatus(ctx context.Context, orgID string) (TokenStatus, error) {
	return s.cfg.Store.TokenStatus(ctx, orgID)
}

// AuthenticateSCIM returns the org a bearer token acts for. argon2id runs only
// for rows whose prefix matches, so a flood of bad tokens costs one indexed
// lookup each.
func (s *Service) AuthenticateSCIM(ctx context.Context, bearer string) (string, error) {
	if !strings.HasPrefix(bearer, authn.TokenPrefixSCIM) {
		return "", ErrUnauthorized
	}
	rows, err := s.cfg.Store.TokensByPrefix(ctx, authn.TokenPrefix(bearer))
	if err != nil {
		return "", err
	}
	for _, r := range rows {
		if ok, err := secrethash.VerifyToken(bearer, r.Hash); err == nil && ok {
			if err := s.cfg.Store.TouchToken(ctx, r.ID); err != nil {
				return "", err
			}
			return r.OrgID, nil
		}
	}
	return "", ErrUnauthorized
}

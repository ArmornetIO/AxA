package directory

import (
	"context"
	"errors"
	"slices"
)

// Join links a provisioned person at sign-in and, in scim mode, decides their
// membership. Linking needs a verified email from a connector that is the
// org's own and not global: a global connector vouches for addresses in every
// org, so linking through it would let anyone with an address there inherit a
// directory role.
func (s *Service) Join(ctx context.Context, in SignIn) (JoinResult, error) {
	if in.OrgID == "" {
		return JoinResult{}, nil
	}
	st, err := s.Settings(ctx, in.OrgID)
	if err != nil {
		return JoinResult{}, err
	}
	if err := s.link(ctx, in); err != nil {
		return JoinResult{}, err
	}
	if st.Mode != ModeSCIM {
		return JoinResult{}, nil
	}
	su, err := s.cfg.Store.UserByPerson(ctx, in.OrgID, in.UserID)
	if errors.Is(err, ErrNotFound) {
		// Someone the directory never provisioned holds no row here. One left
		// by a race (an invite accepted across the cut-over) goes now, rather
		// than staying visible to every other reader of membership.
		return JoinResult{Managed: true}, s.apply(ctx, in.OrgID, []MembershipChange{{UserID: in.UserID, Op: OpRemove}})
	}
	if err != nil {
		return JoinResult{}, err
	}
	ins, err := s.cfg.Store.Inputs(ctx, in.OrgID, []string{su.ID})
	if err != nil || len(ins) == 0 {
		return JoinResult{Managed: true}, err
	}
	want := s.effective(ins[0], st.DefaultRole)
	if err := s.apply(ctx, in.OrgID, []MembershipChange{want}); err != nil {
		return JoinResult{}, err
	}
	if want.Op != OpUpsert {
		return JoinResult{Managed: true}, nil
	}
	return JoinResult{Managed: true, Role: want.Role}, nil
}

func (s *Service) link(ctx context.Context, in SignIn) error {
	if !in.EmailVerified || in.Email == "" || in.UserID == "" {
		return nil
	}
	own, err := s.ownConnector(ctx, in.OrgID, in.ConnectorID)
	if err != nil || !own {
		return err
	}
	if _, err := s.cfg.Store.UserByPerson(ctx, in.OrgID, in.UserID); err == nil {
		return nil
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	key, err := s.orgKey(ctx, in.OrgID)
	if err != nil {
		return err
	}
	rows, _, err := s.cfg.Store.Users(ctx, in.OrgID, IndexQuery{Col: IndexUserName, Value: index(key, FilterUserName, in.Email)}, Page{StartIndex: 1, Count: 1})
	if err != nil || len(rows) == 0 {
		return err
	}
	linked, err := s.cfg.Store.LinkUser(ctx, in.OrgID, rows[0].ID, in.UserID)
	if err != nil && !errors.Is(err, ErrUniqueness) {
		return err
	}
	if !linked {
		// Never relinked: whoever claimed the row first keeps it.
		s.emit(ctx, ChangeLinkRefused, in.OrgID, in.UserID)
	}
	return nil
}

func (s *Service) ownConnector(ctx context.Context, orgID, connectorID string) (bool, error) {
	if connectorID == "" {
		return false, nil
	}
	ids, err := s.cfg.Connectors.ListConnectorIDs(ctx, orgID)
	if err != nil || !slices.Contains(ids, connectorID) {
		return false, err
	}
	global, err := s.cfg.Connectors.IsGlobalConnector(ctx, connectorID)
	return err == nil && !global, err
}

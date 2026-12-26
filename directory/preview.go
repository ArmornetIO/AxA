package directory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// transitions is every mode change allowed; claims arrives with its own
// sign-in path, and until then an org cannot enter it.
var transitions = map[Mode][]Mode{
	ModeOff:  {ModeSCIM},
	ModeSCIM: {ModeOff},
}

// Preview is what SetMode would do, computed from linked people only: nobody
// is added on an address the directory merely pushed.
func (s *Service) Preview(ctx context.Context, orgID string, to Mode, callerID string) (Preview, error) {
	p, _, err := s.plan(ctx, orgID, to, callerID)
	return p, err
}

// SetMode commits a preview. The hash must be a fresh preview's, so nobody
// commits a diff that changed under them.
func (s *Service) SetMode(ctx context.Context, orgID string, to Mode, previewHash, callerID string) error {
	p, from, err := s.plan(ctx, orgID, to, callerID)
	if err != nil {
		return err
	}
	if p.Hash != previewHash {
		return ErrStalePreview
	}
	if p.Refused != "" {
		return fmt.Errorf("%w: %s", ErrRefused, p.Refused)
	}
	var plan []MembershipChange
	for _, r := range append(slices.Clone(p.Changes), p.Gains...) {
		plan = append(plan, MembershipChange{UserID: r.UserID, Op: OpUpsert, Role: r.To})
	}
	for _, r := range p.Removes {
		plan = append(plan, MembershipChange{UserID: r.UserID, Op: OpRemove})
	}
	if _, err := s.orgKey(ctx, orgID); err != nil { // the mode lives on the org's row
		return err
	}
	res, err := s.cfg.Store.SetMode(ctx, orgID, from, to, s.cfg.Roles[0], plan)
	if err != nil {
		return err
	}
	s.emit(ctx, ChangeModeChanged, orgID, callerID)
	// The mode is committed by now; a host hook that fails leaves grants that
	// no membership reaches, and is reported for an operator to rerun.
	return s.report(ctx, orgID, res)
}

func (s *Service) plan(ctx context.Context, orgID string, to Mode, callerID string) (Preview, Mode, error) {
	st, err := s.Settings(ctx, orgID)
	if err != nil {
		return Preview{}, "", err
	}
	if !slices.Contains(transitions[st.Mode], to) {
		return Preview{}, st.Mode, ErrBadTransition
	}
	var p Preview
	if to == ModeSCIM {
		if p, err = s.cutover(ctx, orgID, st.DefaultRole, callerID); err != nil {
			return Preview{}, st.Mode, err
		}
	}
	p.Hash = previewHash(st.Mode, to, p)
	return p, st.Mode, nil
}

func (s *Service) cutover(ctx context.Context, orgID string, defaultRole Role, callerID string) (Preview, error) {
	rows, err := s.cfg.Store.Memberships(ctx, orgID)
	if err != nil {
		return Preview{}, err
	}
	ins, err := s.cfg.Store.Inputs(ctx, orgID, nil)
	if err != nil {
		return Preview{}, err
	}
	want := map[string]Role{}
	for _, in := range ins {
		if c := s.effective(in, defaultRole); c.Op == OpUpsert {
			want[in.UserID] = c.Role
		}
	}
	var p Preview
	top, callerKeeps, topLeft := s.cfg.Roles[0], false, 0
	for _, m := range rows {
		to, ok := want[m.UserID]
		delete(want, m.UserID)
		switch {
		case !ok:
			p.Removes = append(p.Removes, PreviewRow{UserID: m.UserID, From: m.Role})
		case to == m.Role:
			p.Keeps = append(p.Keeps, PreviewRow{UserID: m.UserID, From: m.Role, To: to})
		default:
			p.Changes = append(p.Changes, PreviewRow{UserID: m.UserID, From: m.Role, To: to})
		}
		if ok && to == top {
			topLeft++
			callerKeeps = callerKeeps || m.UserID == callerID
		}
	}
	for id, to := range want {
		p.Gains = append(p.Gains, PreviewRow{UserID: id, To: to})
		if to == top {
			topLeft++
			callerKeeps = callerKeeps || id == callerID
		}
	}
	for _, l := range [][]PreviewRow{p.Keeps, p.Changes, p.Gains, p.Removes} {
		slices.SortFunc(l, func(a, b PreviewRow) int { return strings.Compare(a.UserID, b.UserID) })
	}
	switch {
	case topLeft == 0:
		p.Refused = RefusedNoOwner
	case !callerKeeps:
		p.Refused = RefusedRemovesCaller
	}
	return p, nil
}

func previewHash(from, to Mode, p Preview) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s>%s\n", from, to)
	for i, l := range [][]PreviewRow{p.Keeps, p.Changes, p.Gains, p.Removes} {
		for _, r := range l {
			fmt.Fprintf(h, "%d %s %s %s\n", i, r.UserID, r.From, r.To)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

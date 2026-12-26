package web

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/ArmornetIO/axa/authn"
)

// DeviceApprover names whoever holds a live session on a request, for
// dex.Config.DeviceApprover. A session exists only after the host's whole
// sign-in, second factor included, which the device flow itself skips;
// approving a code from one is how a command-line sign-in inherits it.
func DeviceApprover(sessions authn.SessionLookup, cookies *Cookies) func(*http.Request) string {
	p := authn.NewSessionProvider(sessions, cookies.Session)
	return func(r *http.Request) string {
		c, err := p.ValidateToken(r.Context(), cookies.Token(r))
		if err != nil {
			return ""
		}
		return c.Subject()
	}
}

// Purger is a store that can drop its expired rows.
type Purger interface {
	Purge(ctx context.Context) error
}

// PurgeAll sweeps each store in order and stops at the first failure.
func PurgeAll(stores ...Purger) func(context.Context) error {
	return func(ctx context.Context) error {
		for _, s := range stores {
			if err := s.Purge(ctx); err != nil {
				return fmt.Errorf("purge %T: %w", s, err)
			}
		}
		return nil
	}
}

// PurgeEvery runs purge on a timer until ctx ends. A failed sweep is logged
// and retried on the next tick: expired rows are refused on read anyway.
func PurgeEvery(ctx context.Context, every time.Duration, purge func(context.Context) error) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := purge(ctx); err != nil {
				slog.WarnContext(ctx, "identity: session purge failed", "err", err)
			}
		}
	}
}

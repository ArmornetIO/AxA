// Deprecated: use github.com/ArmornetIO/axa/secrets/google/gcp. This module
// forwards to it for one release so a host can move on its own schedule, and is
// removed after.
package gcp

import (
	"context"

	"github.com/ArmornetIO/axa/secrets/google/gcp"
)

// Deprecated: use gcp.Config from github.com/ArmornetIO/axa/secrets/google/gcp.
type Config = gcp.Config

// Deprecated: use gcp.Store from github.com/ArmornetIO/axa/secrets/google/gcp.
type Store = gcp.Store

// Deprecated: use gcp.ErrNotReadable from github.com/ArmornetIO/axa/secrets/google/gcp.
var ErrNotReadable = gcp.ErrNotReadable

// Deprecated: use gcp.New from github.com/ArmornetIO/axa/secrets/google/gcp.
func New(ctx context.Context, cfg Config) (*Store, error) { return gcp.New(ctx, cfg) }

// Deprecated: use gcp.ValidLocation from github.com/ArmornetIO/axa/secrets/google/gcp.
func ValidLocation(loc string) bool { return gcp.ValidLocation(loc) }

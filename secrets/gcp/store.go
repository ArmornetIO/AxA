// Package gcp reads secrets from Google Secret Manager for axa/secrets.
// It is its own module so hosts that never read Google link no Google SDK.
package gcp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ArmornetIO/axa/secrets"
)

// Config builds a Store. Sign-in is Application Default Credentials, which on
// GKE is the pod's Workload Identity: no credential is ever configured.
type Config struct {
	// Timeout bounds one read. Zero uses 10s.
	Timeout time.Duration
}

type api interface {
	AccessSecretVersion(context.Context, *secretmanagerpb.AccessSecretVersionRequest, ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
}

// Store reads `projects/P/secrets/S/versions/V` locations.
type Store struct {
	client  api
	timeout time.Duration
}

var _ secrets.Store = (*Store)(nil)

func New(ctx context.Context, cfg Config) (*Store, error) {
	c, err := secretmanager.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("gcp: secret manager client: %w", err)
	}
	return newStore(c, cfg), nil
}

func newStore(c api, cfg Config) *Store {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Store{client: c, timeout: cfg.Timeout}
}

// A project id or number, a secret id, and a version number or latest.
var locationRE = regexp.MustCompile(`^projects/([a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20})/secrets/[A-Za-z0-9_-]{1,255}/versions/(latest|[1-9][0-9]{0,18})$`)

// ValidLocation reports whether loc names one secret version. Hosts check it
// when config is saved or loaded, so a typo fails there and not as a refused
// read hours later.
func ValidLocation(loc string) bool { return locationRE.MatchString(loc) }

// ErrNotReadable is permanent: the secret is missing or this host may not
// read it upstream. Retrying will not help.
var ErrNotReadable = errors.New("gcp: secret not readable")

func (s *Store) Read(ctx context.Context, location string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	resp, err := s.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{Name: location})
	if err == nil {
		return resp.GetPayload().GetData(), nil
	}
	// Only the code is kept: upstream error text can quote the request.
	switch code := status.Code(err); code {
	case codes.NotFound, codes.PermissionDenied, codes.InvalidArgument, codes.FailedPrecondition:
		return nil, fmt.Errorf("%w (%s)", ErrNotReadable, code)
	default:
		return nil, fmt.Errorf("%w (gcp %s)", secrets.ErrUnavailable, code)
	}
}

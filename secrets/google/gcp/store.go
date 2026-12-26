// Package gcp reads secrets from Google Secret Manager for axa/secrets.
// Its module, axa/secrets/google, is separate so hosts that never read Google
// link no Google SDK.
package gcp

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ArmornetIO/axa/secrets"
)

// Config builds a Store. Sign-in is Application Default Credentials, which on
// GKE is the pod's Workload Identity: no credential is ever configured.
type Config struct {
	// Timeout bounds one read. Zero uses 10s.
	Timeout time.Duration
	// Projects are the projects List walks. Secret Manager lists per project,
	// so a store with none lists nothing.
	Projects []string
}

type api interface {
	AccessSecretVersion(context.Context, *secretmanagerpb.AccessSecretVersionRequest, ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error)
	// listSecrets and newestVersion wrap the client's iterators, which cannot
	// be faked, so tests swap this seam rather than the SDK.
	listSecrets(ctx context.Context, project string) ([]*secretmanagerpb.Secret, error)
	newestVersion(ctx context.Context, secret string) (*secretmanagerpb.SecretVersion, error)
}

// Store reads `projects/P/secrets/S/versions/V` locations.
type Store struct {
	client   api
	timeout  time.Duration
	projects []string
}

var _ secrets.Store = (*Store)(nil)

func New(ctx context.Context, cfg Config) (*Store, error) {
	c, err := secretmanager.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("gcp: secret manager client: %w", err)
	}
	return newStore(client{c}, cfg), nil
}

// client is the SDK client with its iterators collected into slices.
type client struct{ *secretmanager.Client }

func (c client) listSecrets(ctx context.Context, project string) ([]*secretmanagerpb.Secret, error) {
	it := c.ListSecrets(ctx, &secretmanagerpb.ListSecretsRequest{Parent: "projects/" + project})
	var out []*secretmanagerpb.Secret
	for {
		s, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
}

// newestVersion is the first version listed: Secret Manager lists them newest
// first. nil when the secret has none.
func (c client) newestVersion(ctx context.Context, secret string) (*secretmanagerpb.SecretVersion, error) {
	it := c.ListSecretVersions(ctx, &secretmanagerpb.ListSecretVersionsRequest{Parent: secret, PageSize: 1})
	v, err := it.Next()
	if errors.Is(err, iterator.Done) {
		return nil, nil
	}
	return v, err
}

func newStore(c api, cfg Config) *Store {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Store{client: c, timeout: cfg.Timeout, projects: cfg.Projects}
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

// List walks each configured project. A version's time is its newest
// version's, read per secret; a secret whose versions cannot be listed keeps
// its creation time rather than failing the whole list.
func (s *Store) List(ctx context.Context) ([]secrets.Entry, error) {
	var out []secrets.Entry
	for _, p := range s.projects {
		list, err := s.client.listSecrets(ctx, p)
		if err != nil {
			return nil, listErr(err)
		}
		for _, sec := range list {
			out = append(out, s.entry(ctx, sec))
		}
	}
	return out, nil
}

func (s *Store) entry(ctx context.Context, sec *secretmanagerpb.Secret) secrets.Entry {
	e := secrets.Entry{Location: sec.GetName(), Created: sec.GetCreateTime().AsTime()}
	e.Changed = e.Created
	if v, err := s.client.newestVersion(ctx, sec.GetName()); err == nil && v != nil {
		e.Changed = v.GetCreateTime().AsTime()
	}
	if r := sec.GetRotation(); r.GetNextRotationTime() != nil && r.GetRotationPeriod() != nil {
		e.RotationEnabled = true
		e.Rotated = r.GetNextRotationTime().AsTime().Add(-r.GetRotationPeriod().AsDuration())
	}
	tags := map[string]string{}
	for k, v := range sec.GetLabels() {
		tags[k] = v
	}
	for k, v := range sec.GetAnnotations() {
		if strings.HasPrefix(k, "armornet-") {
			tags[k] = v
		}
	}
	if len(tags) > 0 {
		e.Tags = tags
	}
	return e
}

// listErr keeps only the code, as Read does: upstream text can quote the request.
func listErr(err error) error {
	switch code := status.Code(err); code {
	case codes.PermissionDenied:
		return secrets.ErrListDenied
	case codes.NotFound, codes.InvalidArgument, codes.FailedPrecondition:
		return fmt.Errorf("%w (%s)", ErrNotReadable, code)
	default:
		return fmt.Errorf("%w (gcp %s)", secrets.ErrUnavailable, code)
	}
}

// SecretOf trims a mapping location to its secret: projects/P/secrets/S.
// Hosts use it to attach mapped names to listed secrets.
func SecretOf(location string) string {
	if i := strings.Index(location, "/versions/"); i >= 0 {
		return location[:i]
	}
	return location
}

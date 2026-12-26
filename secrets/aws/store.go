// Package aws reads secrets from AWS Secrets Manager for axa/secrets.
// It is its own module so hosts that never read AWS link no AWS SDK.
package aws

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/ArmornetIO/axa/secrets"
)

// Sign-in sources. None reads the host environment: each takes its paths and
// role from Config, so what a store signs in as is what its config says.
const (
	// SourceWebIdentity exchanges a projected OIDC token (EKS, or any
	// cluster AWS trusts) for RoleARN.
	SourceWebIdentity = "web-identity"
	// SourceGKEMetadata exchanges a Google-signed ID token from the GKE
	// metadata server for RoleARN, so a relay on Google reads AWS keylessly.
	SourceGKEMetadata = "gke-metadata"
	// SourceIMDS is the EC2 instance role, through IMDSv2.
	SourceIMDS = "imds"
)

// Config builds a Store. No field holds a credential.
type Config struct {
	Region    string
	Source    string
	RoleARN   string
	TokenFile string
	// Audience is the ID token audience for SourceGKEMetadata. Empty is
	// sts.amazonaws.com.
	Audience string
	// Timeout bounds one call. Zero uses 10s.
	Timeout time.Duration
	// HTTPClient is optional; tests point it at a fake metadata server.
	HTTPClient *http.Client
}

type api interface {
	GetSecretValue(context.Context, *secretsmanager.GetSecretValueInput, ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
	ListSecrets(context.Context, *secretsmanager.ListSecretsInput, ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error)
}

// Store reads Secrets Manager ARNs in one region.
type Store struct {
	client  api
	timeout time.Duration
}

var _ secrets.Store = (*Store)(nil)

// ErrNotReadable is permanent: the secret is missing or this host may not
// read it upstream. Retrying will not help.
var ErrNotReadable = errors.New("aws: secret not readable")

// New signs in with cfg.Source and returns a Store for cfg.Region.
func New(cfg Config) (*Store, error) {
	if cfg.Region == "" {
		return nil, errors.New("aws: region is required")
	}
	creds, err := Credentials(cfg)
	if err != nil {
		return nil, err
	}
	base := sdk.Config{Region: cfg.Region, Credentials: creds}
	if cfg.HTTPClient != nil {
		base.HTTPClient = cfg.HTTPClient
	}
	return newStore(secretsmanager.NewFromConfig(base), cfg), nil
}

// Credentials signs in as cfg says (Source, RoleARN, TokenFile, Audience),
// cached, for any AWS client the host builds: the same keyless sign-in a Store
// uses, without reading Secrets Manager.
func Credentials(cfg Config) (sdk.CredentialsProvider, error) {
	base := sdk.Config{Region: cfg.Region}
	if cfg.HTTPClient != nil {
		base.HTTPClient = cfg.HTTPClient
	}
	var provider sdk.CredentialsProvider
	switch cfg.Source {
	case SourceWebIdentity:
		if cfg.RoleARN == "" || cfg.TokenFile == "" {
			return nil, errors.New("aws: web-identity needs a role and a token file")
		}
		provider = stscreds.NewWebIdentityRoleProvider(sts.NewFromConfig(base), cfg.RoleARN, stscreds.IdentityTokenFile(cfg.TokenFile))
	case SourceGKEMetadata:
		if cfg.RoleARN == "" {
			return nil, errors.New("aws: gke-metadata needs a role")
		}
		aud := cfg.Audience
		if aud == "" {
			aud = "sts.amazonaws.com"
		}
		hc := cfg.HTTPClient
		if hc == nil {
			hc = &http.Client{Timeout: 10 * time.Second}
		}
		provider = stscreds.NewWebIdentityRoleProvider(sts.NewFromConfig(base), cfg.RoleARN, googleIDToken{client: hc, audience: aud})
	case SourceIMDS:
		provider = ec2rolecreds.New()
	default:
		return nil, fmt.Errorf("aws: sign-in source %q: want %s, %s or %s", cfg.Source, SourceWebIdentity, SourceGKEMetadata, SourceIMDS)
	}
	return sdk.NewCredentialsCache(provider), nil
}

func newStore(c api, cfg Config) *Store {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Store{client: c, timeout: cfg.Timeout}
}

// googleMetadataIdentity is the GKE metadata server's ID token endpoint.
const googleMetadataIdentity = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"

// googleIDToken fetches a fresh Google-signed ID token for each exchange.
type googleIDToken struct {
	client   *http.Client
	audience string
	endpoint string // tests only
}

func (g googleIDToken) GetIdentityToken() ([]byte, error) {
	ep := g.endpoint
	if ep == "" {
		ep = googleMetadataIdentity
	}
	req, err := http.NewRequest(http.MethodGet, ep+"?format=full&audience="+url.QueryEscape(g.audience), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("aws: google id token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("aws: google id token: status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<10))
}

func (s *Store) Read(ctx context.Context, location string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	out, err := s.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: &location})
	if err != nil {
		return nil, readErr(err)
	}
	if out.SecretString != nil {
		return []byte(*out.SecretString), nil
	}
	return out.SecretBinary, nil
}

// maxListPages bounds one List: 100 secrets a page.
const maxListPages = 100

// List walks every secret in the region the identity may list. It calls
// ListSecrets only, which returns metadata and never a value.
func (s *Store) List(ctx context.Context) ([]secrets.Entry, error) {
	var out []secrets.Entry
	var next *string
	for range maxListPages {
		cctx, cancel := context.WithTimeout(ctx, s.timeout)
		page, err := s.client.ListSecrets(cctx, &secretsmanager.ListSecretsInput{MaxResults: sdk.Int32(100), NextToken: next})
		cancel()
		if err != nil {
			return nil, listErr(err)
		}
		for _, e := range page.SecretList {
			entry := secrets.Entry{
				Location:        sdk.ToString(e.ARN),
				Created:         sdk.ToTime(e.CreatedDate),
				Changed:         sdk.ToTime(e.LastChangedDate),
				Rotated:         sdk.ToTime(e.LastRotatedDate),
				RotationEnabled: sdk.ToBool(e.RotationEnabled),
				LastAccessed:    sdk.ToTime(e.LastAccessedDate),
			}
			if len(e.Tags) > 0 {
				entry.Tags = make(map[string]string, len(e.Tags))
				for _, t := range e.Tags {
					entry.Tags[sdk.ToString(t.Key)] = sdk.ToString(t.Value)
				}
			}
			out = append(out, entry)
		}
		if page.NextToken == nil || *page.NextToken == "" {
			return out, nil
		}
		next = page.NextToken
	}
	return out, nil
}

// readErr and listErr keep only the error code: upstream messages can quote
// the request.
func readErr(err error) error {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		switch ae.ErrorCode() {
		case "ResourceNotFoundException", "AccessDeniedException", "InvalidRequestException", "InvalidParameterException", "DecryptionFailure":
			return fmt.Errorf("%w (%s)", ErrNotReadable, ae.ErrorCode())
		}
		return fmt.Errorf("%w (aws %s)", secrets.ErrUnavailable, ae.ErrorCode())
	}
	return fmt.Errorf("%w (aws)", secrets.ErrUnavailable)
}

func listErr(err error) error {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		if ae.ErrorCode() == "AccessDeniedException" {
			return secrets.ErrListDenied
		}
		return fmt.Errorf("%w (aws %s)", secrets.ErrUnavailable, ae.ErrorCode())
	}
	return fmt.Errorf("%w (aws)", secrets.ErrUnavailable)
}

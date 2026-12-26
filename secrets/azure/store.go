// Package azure reads secrets from Azure Key Vault for axa/secrets.
// It is its own module so hosts that never read Azure link no Azure SDK.
package azure

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/ArmornetIO/axa/secrets"
)

// Sign-in sources. None reads the host environment.
const (
	// SourceFederated presents a projected OIDC token (AKS, or any cluster
	// the app trusts) as the app's client assertion.
	SourceFederated = "federated"
	// SourceGKEMetadata presents a Google-signed ID token as the assertion,
	// so a relay on Google reads Azure keylessly.
	SourceGKEMetadata = "gke-metadata"
	// SourceManagedIdentity is the VM's or pod's managed identity.
	SourceManagedIdentity = "managed-identity"
)

// VaultSuffix is the only host suffix a location may name.
const VaultSuffix = ".vault.azure.net"

// Config builds a Store. No field holds a credential.
type Config struct {
	Source   string
	TenantID string
	ClientID string
	// TokenFile is SourceFederated's projected token, re-read per exchange.
	TokenFile string
	// Vaults are the vault names List walks.
	Vaults []string
	// Timeout bounds one call. Zero uses 10s.
	Timeout time.Duration
}

type api interface {
	get(ctx context.Context, vault, name, version string) (string, error)
	list(ctx context.Context, vault string) ([]*azsecrets.SecretProperties, error)
}

// Store reads https://<vault>.vault.azure.net/secrets/<name>[/<version>].
type Store struct {
	client  api
	vaults  []string
	timeout time.Duration
}

var _ secrets.Store = (*Store)(nil)

// ErrNotReadable is permanent: the secret is missing or this host may not
// read it upstream.
var ErrNotReadable = errors.New("azure: secret not readable")

// New signs in with cfg.Source.
func New(cfg Config) (*Store, error) {
	cred, err := TokenCredential(cfg)
	if err != nil {
		return nil, err
	}
	return newStore(&clients{cred: cred, byVault: map[string]*azsecrets.Client{}}, cfg), nil
}

// TokenCredential signs in as cfg says (Source, TenantID, ClientID,
// TokenFile), for any Azure client the host builds: the same keyless sign-in a
// Store uses, without reading Key Vault.
func TokenCredential(cfg Config) (azcore.TokenCredential, error) {
	var cred azcore.TokenCredential
	var err error
	switch cfg.Source {
	case SourceFederated:
		if cfg.TenantID == "" || cfg.ClientID == "" || cfg.TokenFile == "" {
			return nil, errors.New("azure: federated needs tenant_id, client_id and a token file")
		}
		file := cfg.TokenFile
		cred, err = azidentity.NewClientAssertionCredential(cfg.TenantID, cfg.ClientID, func(context.Context) (string, error) {
			b, err := os.ReadFile(file) // #nosec G304 -- the projected token path from config
			return strings.TrimSpace(string(b)), err
		}, nil)
	case SourceGKEMetadata:
		if cfg.TenantID == "" || cfg.ClientID == "" {
			return nil, errors.New("azure: gke-metadata needs tenant_id and client_id")
		}
		hc := &http.Client{Timeout: 10 * time.Second}
		cred, err = azidentity.NewClientAssertionCredential(cfg.TenantID, cfg.ClientID, func(ctx context.Context) (string, error) {
			return googleIDToken(ctx, hc, googleMetadataIdentity, "api://AzureADTokenExchange")
		}, nil)
	case SourceManagedIdentity:
		var opts azidentity.ManagedIdentityCredentialOptions
		if cfg.ClientID != "" {
			opts.ID = azidentity.ClientID(cfg.ClientID)
		}
		cred, err = azidentity.NewManagedIdentityCredential(&opts)
	default:
		return nil, fmt.Errorf("azure: sign-in source %q: want %s, %s or %s", cfg.Source, SourceFederated, SourceGKEMetadata, SourceManagedIdentity)
	}
	if err != nil {
		return nil, fmt.Errorf("azure: credential: %w", err)
	}
	return cred, nil
}

func newStore(c api, cfg Config) *Store {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &Store{client: c, vaults: cfg.Vaults, timeout: cfg.Timeout}
}

// clients holds one SDK client per vault, built on first use.
type clients struct {
	cred    azcore.TokenCredential
	mu      sync.Mutex
	byVault map[string]*azsecrets.Client
}

func (c *clients) client(vault string) (*azsecrets.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cl, ok := c.byVault[vault]; ok {
		return cl, nil
	}
	cl, err := azsecrets.NewClient("https://"+vault+VaultSuffix, c.cred, nil)
	if err != nil {
		return nil, err
	}
	c.byVault[vault] = cl
	return cl, nil
}

func (c *clients) get(ctx context.Context, vault, name, version string) (string, error) {
	cl, err := c.client(vault)
	if err != nil {
		return "", err
	}
	resp, err := cl.GetSecret(ctx, name, version, nil)
	if err != nil {
		return "", err
	}
	if resp.Value == nil {
		return "", nil
	}
	return *resp.Value, nil
}

func (c *clients) list(ctx context.Context, vault string) ([]*azsecrets.SecretProperties, error) {
	cl, err := c.client(vault)
	if err != nil {
		return nil, err
	}
	var out []*azsecrets.SecretProperties
	pager := cl.NewListSecretPropertiesPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, page.Value...)
	}
	return out, nil
}

// parse splits a location into vault, name and version, holding the host to
// Key Vault's own domain.
func parse(loc string) (vault, name, version string, err error) {
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" {
		return "", "", "", fmt.Errorf("%w: location is not a Key Vault secret URL", ErrNotReadable)
	}
	vault, ok := strings.CutSuffix(u.Host, VaultSuffix)
	if !ok || vault == "" || strings.Contains(vault, ".") {
		return "", "", "", fmt.Errorf("%w: host is not a Key Vault", ErrNotReadable)
	}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "secrets" || parts[1] == "" {
		return "", "", "", fmt.Errorf("%w: location is not a Key Vault secret URL", ErrNotReadable)
	}
	if len(parts) == 3 {
		version = parts[2]
	}
	return vault, parts[1], version, nil
}

func (s *Store) Read(ctx context.Context, location string) ([]byte, error) {
	vault, name, version, err := parse(location)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	v, err := s.client.get(ctx, vault, name, version)
	if err != nil {
		return nil, upstreamErr(err, ErrNotReadable)
	}
	return []byte(v), nil
}

// List walks each configured vault's secret properties: names, dates and
// tags, never a value.
func (s *Store) List(ctx context.Context) ([]secrets.Entry, error) {
	var out []secrets.Entry
	for _, vault := range s.vaults {
		cctx, cancel := context.WithTimeout(ctx, 6*s.timeout)
		props, err := s.client.list(cctx, vault)
		cancel()
		if err != nil {
			return nil, upstreamErr(err, secrets.ErrListDenied)
		}
		for _, p := range props {
			if p == nil || p.ID == nil {
				continue
			}
			e := secrets.Entry{Location: "https://" + vault + VaultSuffix + "/secrets/" + p.ID.Name()}
			if a := p.Attributes; a != nil {
				if a.Created != nil {
					e.Created = *a.Created
				}
				if a.Updated != nil {
					e.Changed = *a.Updated
				}
			}
			if len(p.Tags) > 0 {
				e.Tags = make(map[string]string, len(p.Tags))
				for k, v := range p.Tags {
					if v != nil {
						e.Tags[k] = *v
					}
				}
			}
			out = append(out, e)
		}
	}
	return out, nil
}

// upstreamErr keeps only the status: Azure's messages can quote the request.
// A 401, 403 or 404 is denied, mapped to the caller's permanent error.
func upstreamErr(err error, denied error) error {
	var re *azcore.ResponseError
	if errors.As(err, &re) {
		switch re.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
			if denied == secrets.ErrListDenied {
				return denied
			}
			return fmt.Errorf("%w (status %d)", denied, re.StatusCode)
		}
		return fmt.Errorf("%w (azure status %d)", secrets.ErrUnavailable, re.StatusCode)
	}
	return fmt.Errorf("%w (azure)", secrets.ErrUnavailable)
}

const googleMetadataIdentity = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"

func googleIDToken(ctx context.Context, hc *http.Client, endpoint, audience string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?format=full&audience="+url.QueryEscape(audience), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("azure: google id token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("azure: google id token: status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	return string(b), err
}

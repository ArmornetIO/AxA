package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// VaultStoreConfig reads one KV v2 mount of a HashiCorp Vault or OpenBao
// server, signing in with the host's own service account token through the
// kubernetes or jwt auth method. No field holds a credential.
type VaultStoreConfig struct {
	Address   string
	Namespace string
	// AuthMount is the auth method's mount path, usually kubernetes or jwt.
	AuthMount string
	Role      string
	// Mount is the KV v2 mount read and listed.
	Mount string
	// TokenPath is the JWT presented at login, re-read per login.
	TokenPath string
	Client    *http.Client
}

type vaultStore struct {
	base, ns, mount string
	client          *http.Client
	sess            *session
}

// NewVaultStore builds a store for cfg. Locations are <path>#<field>.
func NewVaultStore(cfg VaultStoreConfig) (Store, error) {
	base, err := httpsBase(cfg.Address)
	if err != nil {
		return nil, err
	}
	if cfg.AuthMount == "" || cfg.Role == "" || cfg.Mount == "" || cfg.TokenPath == "" {
		return nil, errors.New("secrets: vault needs an auth mount, a role, a KV mount and a token path")
	}
	s := &vaultStore{base: base + "/v1/", ns: cfg.Namespace, mount: strings.Trim(cfg.Mount, "/"), client: defaultClient(cfg.Client)}
	s.sess = &session{login: func(ctx context.Context) (string, time.Duration, error) {
		jwt, err := fileToken(cfg.TokenPath)
		if err != nil {
			return "", 0, err
		}
		var out struct {
			Auth struct {
				ClientToken   string `json:"client_token"`
				LeaseDuration int    `json:"lease_duration"`
			} `json:"auth"`
		}
		err = do(ctx, s.client, call{method: http.MethodPost, url: s.base + "auth/" + url.PathEscape(cfg.AuthMount) + "/login",
			header: s.header(""), body: vaultLogin{Role: cfg.Role, JWT: jwt}, out: &out})
		if err != nil {
			return "", 0, fmt.Errorf("vault login: %w", err)
		}
		if out.Auth.ClientToken == "" {
			return "", 0, fmt.Errorf("%w: vault login returned no token", ErrUnavailable)
		}
		return out.Auth.ClientToken, time.Duration(out.Auth.LeaseDuration) * time.Second, nil
	}}
	return s, nil
}

func (s *vaultStore) header(token string) http.Header {
	h := http.Header{}
	if token != "" {
		h.Set("X-Vault-Token", token)
	}
	if s.ns != "" {
		h.Set("X-Vault-Namespace", s.ns)
	}
	return h
}

// authed runs k with the session token, signing in again once on a denial.
func (s *vaultStore) authed(ctx context.Context, k call) error {
	for attempt := 0; ; attempt++ {
		tok, err := s.sess.get(ctx)
		if err != nil {
			return err
		}
		k.header = s.header(tok)
		err = do(ctx, s.client, k)
		if errors.Is(err, errDenied) && attempt == 0 {
			s.sess.drop()
			continue
		}
		return err
	}
}

// escapePath escapes each segment of a KV path.
func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, s := range parts {
		parts[i] = url.PathEscape(s)
	}
	return strings.Join(parts, "/")
}

func (s *vaultStore) Read(ctx context.Context, location string) ([]byte, error) {
	p, field, ok := strings.Cut(location, "#")
	if !ok || p == "" || field == "" || strings.Contains(p, "..") {
		return nil, fmt.Errorf("%w: location is not <path>#<field>", ErrNotReadable)
	}
	var out struct {
		Data struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if err := s.authed(ctx, call{method: http.MethodGet, url: s.base + s.mount + "/data/" + escapePath(p), out: &out}); err != nil {
		return nil, readErr(err)
	}
	raw, ok := out.Data.Data[field]
	if !ok {
		return nil, fmt.Errorf("%w: no such field", ErrNotReadable)
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		return []byte(str), nil
	}
	return raw, nil
}

// vaultMaxDepth bounds the metadata walk.
const vaultMaxDepth = 16

// List walks the mount's metadata tree: LIST on each folder, then GET on each
// secret's metadata. It never touches a data path, so it reads no value.
func (s *vaultStore) List(ctx context.Context) ([]Entry, error) {
	var out []Entry
	err := s.walk(ctx, "", 0, &out)
	return out, err
}

func (s *vaultStore) walk(ctx context.Context, prefix string, depth int, out *[]Entry) error {
	if depth > vaultMaxDepth || len(*out) >= maxEntries {
		return nil
	}
	var list struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	u := s.base + s.mount + "/metadata/" + escapePath(prefix) + "?list=true"
	err := s.authed(ctx, call{method: http.MethodGet, url: u, out: &list})
	if errors.Is(err, ErrNotReadable) && prefix == "" {
		return nil // an empty mount answers 404
	}
	if err != nil {
		return listErr(err)
	}
	for _, k := range list.Data.Keys {
		if strings.HasSuffix(k, "/") {
			if err := s.walk(ctx, prefix+k, depth+1, out); err != nil {
				return err
			}
			continue
		}
		e, err := s.meta(ctx, prefix+k)
		if err != nil {
			return err
		}
		*out = append(*out, e)
	}
	return nil
}

func (s *vaultStore) meta(ctx context.Context, p string) (Entry, error) {
	var m struct {
		Data struct {
			CreatedTime    time.Time         `json:"created_time"`
			UpdatedTime    time.Time         `json:"updated_time"`
			CustomMetadata map[string]string `json:"custom_metadata"`
		} `json:"data"`
	}
	if err := s.authed(ctx, call{method: http.MethodGet, url: s.base + s.mount + "/metadata/" + escapePath(p), out: &m}); err != nil {
		return Entry{}, listErr(err)
	}
	return Entry{Location: p, Created: m.Data.CreatedTime, Changed: m.Data.UpdatedTime, Tags: annotationTags(m.Data.CustomMetadata)}, nil
}

// vaultLogin is the body of a Vault JWT or Kubernetes auth login.
type vaultLogin struct {
	Role string `json:"role"`
	JWT  string `json:"jwt"`
}

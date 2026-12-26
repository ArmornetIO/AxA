package secrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// InfisicalStoreConfig reads Infisical projects as a machine identity, signed
// in through Kubernetes auth with the host's own token (keyless) or through
// universal auth with a client secret the host resolved.
type InfisicalStoreConfig struct {
	// Address is a self-hosted server; empty is https://app.infisical.com.
	Address string
	// Kubernetes selects Kubernetes auth: IdentityID and TokenPath. Otherwise
	// universal auth: ClientID and ClientSecret.
	Kubernetes   bool
	IdentityID   string
	TokenPath    string
	ClientID     string
	ClientSecret TokenFunc
	// Environments are the <project id>/<environment> pairs List walks.
	Environments []string
	Client       *http.Client
}

type infisicalStore struct {
	base   string
	envs   []string
	client *http.Client
	sess   *session
}

// NewInfisicalStore builds a store for cfg. A location is
// <project id>/<environment>/[<path>/]<NAME>.
func NewInfisicalStore(cfg InfisicalStoreConfig) (Store, error) {
	base := "https://app.infisical.com"
	if cfg.Address != "" {
		var err error
		if base, err = httpsBase(cfg.Address); err != nil {
			return nil, err
		}
	}
	s := &infisicalStore{base: base + "/api", envs: cfg.Environments, client: defaultClient(cfg.Client)}
	var login func(ctx context.Context) (string, any, error)
	switch {
	case cfg.Kubernetes && cfg.IdentityID != "" && cfg.TokenPath != "":
		login = func(context.Context) (string, any, error) {
			jwt, err := fileToken(cfg.TokenPath)
			return "/v1/auth/kubernetes-auth/login", kubernetesLogin{IdentityID: cfg.IdentityID, JWT: jwt}, err
		}
	case !cfg.Kubernetes && cfg.ClientID != "" && cfg.ClientSecret != nil:
		login = func(ctx context.Context) (string, any, error) {
			secret, err := cfg.ClientSecret(ctx)
			return "/v1/auth/universal-auth/login", universalLogin{ClientID: cfg.ClientID, ClientSecret: secret}, err
		}
	default:
		return nil, errors.New("secrets: infisical needs an identity id and token path (kubernetes) or a client id and secret (universal)")
	}
	s.sess = &session{login: func(ctx context.Context) (string, time.Duration, error) {
		p, body, err := login(ctx)
		if err != nil {
			return "", 0, err
		}
		var out struct {
			AccessToken string `json:"accessToken"`
			ExpiresIn   int    `json:"expiresIn"`
		}
		if err := do(ctx, s.client, call{method: http.MethodPost, url: s.base + p, body: body, out: &out}); err != nil {
			return "", 0, fmt.Errorf("infisical login: %w", err)
		}
		return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
	}}
	return s, nil
}

func (s *infisicalStore) get(ctx context.Context, p string, q url.Values, out any) error {
	for attempt := 0; ; attempt++ {
		tok, err := s.sess.get(ctx)
		if err != nil {
			return err
		}
		err = do(ctx, s.client, call{method: http.MethodGet, url: s.base + p + "?" + q.Encode(), header: http.Header{"Authorization": {"Bearer " + tok}}, out: out})
		if errors.Is(err, errDenied) && attempt == 0 {
			s.sess.drop()
			continue
		}
		return err
	}
}

func (s *infisicalStore) Read(ctx context.Context, location string) ([]byte, error) {
	p := strings.Split(location, "/")
	if len(p) < 3 || strings.Contains(location, "..") {
		return nil, fmt.Errorf("%w: location is not <project>/<environment>/[<path>/]<NAME>", ErrNotReadable)
	}
	name := p[len(p)-1]
	dir := "/" + strings.Join(p[2:len(p)-1], "/")
	var out struct {
		Secret struct {
			SecretValue string `json:"secretValue"`
		} `json:"secret"`
	}
	q := url.Values{"workspaceId": {p[0]}, "environment": {p[1]}, "secretPath": {dir}, "expandSecretReferences": {"true"}}
	if err := s.get(ctx, "/v3/secrets/raw/"+url.PathEscape(name), q, &out); err != nil {
		return nil, readErr(err)
	}
	return []byte(out.Secret.SecretValue), nil
}

// List reads each environment's secrets recursively with values hidden
// (viewSecretValue=false). Its decoder has no value field either, so a
// server that ignored the flag still leaves nothing in memory past decode.
func (s *infisicalStore) List(ctx context.Context) ([]Entry, error) {
	var out []Entry
	for _, pe := range s.envs {
		project, env, ok := strings.Cut(pe, "/")
		if !ok {
			continue
		}
		var list struct {
			Secrets []struct {
				SecretKey  string    `json:"secretKey"`
				SecretPath string    `json:"secretPath"`
				CreatedAt  time.Time `json:"createdAt"`
				UpdatedAt  time.Time `json:"updatedAt"`
				Tags       []struct {
					Slug string `json:"slug"`
				} `json:"tags"`
			} `json:"secrets"`
		}
		q := url.Values{"workspaceId": {project}, "environment": {env}, "secretPath": {"/"}, "recursive": {"true"},
			"viewSecretValue": {"false"}, "expandSecretReferences": {"false"}}
		if err := s.get(ctx, "/v3/secrets/raw", q, &list); err != nil {
			return nil, listErr(err)
		}
		for _, sec := range list.Secrets {
			loc := path.Join(project, env, strings.Trim(sec.SecretPath, "/"), sec.SecretKey)
			e := Entry{Location: loc, Created: sec.CreatedAt, Changed: sec.UpdatedAt}
			if len(sec.Tags) > 0 {
				e.Tags = map[string]string{}
				for _, t := range sec.Tags {
					e.Tags[t.Slug] = ""
				}
			}
			out = append(out, e)
		}
	}
	return out, nil
}

// kubernetesLogin is the body of an Infisical Kubernetes auth login.
type kubernetesLogin struct {
	IdentityID string `json:"identityId"`
	JWT        string `json:"jwt"`
}

// universalLogin is the body of an Infisical universal auth login.
type universalLogin struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
}

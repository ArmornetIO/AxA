package secrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// DopplerStoreConfig reads Doppler configs with a service token the host
// resolved. Doppler has no list-only permission: the token can read values,
// which is why it stays on the host.
type DopplerStoreConfig struct {
	Token TokenFunc
	// Configs are the <project>/<config> pairs List walks.
	Configs []string
	// API is Doppler's API base; empty is https://api.doppler.com.
	API    string
	Client *http.Client
}

type dopplerStore struct {
	api     string
	token   TokenFunc
	configs []string
	client  *http.Client
}

// NewDopplerStore builds a store for cfg. A location is
// <project>/<config>/<NAME>.
func NewDopplerStore(cfg DopplerStoreConfig) (Store, error) {
	if cfg.Token == nil {
		return nil, errors.New("secrets: doppler needs a token")
	}
	api := "https://api.doppler.com"
	if cfg.API != "" {
		var err error
		if api, err = httpsBase(cfg.API); err != nil {
			return nil, err
		}
	}
	return &dopplerStore{api: api, token: cfg.Token, configs: cfg.Configs, client: defaultClient(cfg.Client)}, nil
}

func (s *dopplerStore) get(ctx context.Context, path string, q url.Values, out any) error {
	tok, err := s.token(ctx)
	if err != nil {
		return err
	}
	return do(ctx, s.client, call{method: http.MethodGet, url: s.api + path + "?" + q.Encode(), header: http.Header{"Authorization": {"Bearer " + tok}}, out: out})
}

func (s *dopplerStore) Read(ctx context.Context, location string) ([]byte, error) {
	p := strings.Split(location, "/")
	if len(p) != 3 || p[0] == "" || p[1] == "" || p[2] == "" {
		return nil, fmt.Errorf("%w: location is not <project>/<config>/<NAME>", ErrNotReadable)
	}
	var out struct {
		Value struct {
			Raw string `json:"raw"`
		} `json:"value"`
	}
	if err := s.get(ctx, "/v3/configs/config/secret", url.Values{"project": {p[0]}, "config": {p[1]}, "name": {p[2]}}, &out); err != nil {
		return nil, readErr(err)
	}
	return []byte(out.Value.Raw), nil
}

// List reads each config's secret names, the one Doppler endpoint that
// returns names without values. Doppler's own DOPPLER_* entries are skipped.
// Doppler reports no times for a name.
func (s *dopplerStore) List(ctx context.Context) ([]Entry, error) {
	var out []Entry
	for _, pc := range s.configs {
		project, config, ok := strings.Cut(pc, "/")
		if !ok {
			continue
		}
		var names struct {
			Names []string `json:"names"`
		}
		if err := s.get(ctx, "/v3/configs/config/secrets/names", url.Values{"project": {project}, "config": {config}}, &names); err != nil {
			return nil, listErr(err)
		}
		for _, n := range names.Names {
			if strings.HasPrefix(n, "DOPPLER_") {
				continue
			}
			out = append(out, Entry{Location: project + "/" + config + "/" + n})
		}
	}
	return out, nil
}

package secrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OnePasswordStoreConfig reads items through a 1Password Connect server with a
// Connect token the host resolved. Connect has no list-only permission: the
// token can read values, which is why it stays on the host.
type OnePasswordStoreConfig struct {
	Address string
	Token   TokenFunc
	// Vaults are the vault ids List walks.
	Vaults []string
	Client *http.Client
}

type onePasswordStore struct {
	base   string
	token  TokenFunc
	vaults []string
	client *http.Client
}

// NewOnePasswordStore builds a store for cfg. A location is
// <vault id>/<item id>/<field label or id>.
func NewOnePasswordStore(cfg OnePasswordStoreConfig) (Store, error) {
	base, err := httpsBase(cfg.Address)
	if err != nil {
		return nil, err
	}
	if cfg.Token == nil {
		return nil, errors.New("secrets: onepassword needs a token")
	}
	return &onePasswordStore{base: base + "/v1/vaults/", token: cfg.Token, vaults: cfg.Vaults, client: defaultClient(cfg.Client)}, nil
}

func (s *onePasswordStore) get(ctx context.Context, u string, out any) error {
	tok, err := s.token(ctx)
	if err != nil {
		return err
	}
	return do(ctx, s.client, call{method: http.MethodGet, url: u, header: http.Header{"Authorization": {"Bearer " + tok}}, out: out})
}

func (s *onePasswordStore) Read(ctx context.Context, location string) ([]byte, error) {
	p := strings.SplitN(location, "/", 3)
	if len(p) != 3 || p[0] == "" || p[1] == "" || p[2] == "" {
		return nil, fmt.Errorf("%w: location is not <vault>/<item>/<field>", ErrNotReadable)
	}
	var item struct {
		Fields []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
			Value string `json:"value"`
		} `json:"fields"`
	}
	if err := s.get(ctx, s.base+url.PathEscape(p[0])+"/items/"+url.PathEscape(p[1]), &item); err != nil {
		return nil, readErr(err)
	}
	for _, f := range item.Fields {
		if f.Label == p[2] || f.ID == p[2] {
			return []byte(f.Value), nil
		}
	}
	return nil, fmt.Errorf("%w: no such field", ErrNotReadable)
}

// List reads each vault's item summaries: titles, tags and dates. Summaries
// carry no fields, so no value is fetched.
func (s *onePasswordStore) List(ctx context.Context) ([]Entry, error) {
	var out []Entry
	for _, v := range s.vaults {
		var items []struct {
			ID        string    `json:"id"`
			Title     string    `json:"title"`
			Tags      []string  `json:"tags"`
			CreatedAt time.Time `json:"createdAt"`
			UpdatedAt time.Time `json:"updatedAt"`
		}
		if err := s.get(ctx, s.base+url.PathEscape(v)+"/items", &items); err != nil {
			return nil, listErr(err)
		}
		for _, it := range items {
			e := Entry{Location: v + "/" + it.ID, Created: it.CreatedAt, Changed: it.UpdatedAt}
			if it.Title != "" || len(it.Tags) > 0 {
				e.Tags = map[string]string{}
				if it.Title != "" {
					e.Tags["title"] = it.Title
				}
				for _, t := range it.Tags {
					e.Tags[t] = ""
				}
			}
			out = append(out, e)
		}
	}
	return out, nil
}

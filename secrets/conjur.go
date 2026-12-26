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

// ConjurStoreConfig reads one CyberArk Conjur account, signing in through
// authn-jwt with the host's own service account token. No field holds a
// credential. authn-k8s is not offered: it needs a client certificate
// injected into the pod, which the host's own token makes unnecessary.
type ConjurStoreConfig struct {
	Address string
	Account string
	// ServiceID is the authn-jwt authenticator's service id.
	ServiceID string
	TokenPath string
	Client    *http.Client
}

type conjurStore struct {
	base, account string
	client        *http.Client
	sess          *session
}

// conjurTokenTTL is under Conjur's 8-minute access token lifetime.
const conjurTokenTTL = 6 * time.Minute

// NewConjurStore builds a store for cfg. A location is a variable id.
func NewConjurStore(cfg ConjurStoreConfig) (Store, error) {
	base, err := httpsBase(cfg.Address)
	if err != nil {
		return nil, err
	}
	if cfg.Account == "" || cfg.ServiceID == "" || cfg.TokenPath == "" {
		return nil, errors.New("secrets: conjur needs an account, an authn-jwt service id and a token path")
	}
	s := &conjurStore{base: base, account: cfg.Account, client: defaultClient(cfg.Client)}
	s.sess = &session{login: func(ctx context.Context) (string, time.Duration, error) {
		jwt, err := fileToken(cfg.TokenPath)
		if err != nil {
			return "", 0, err
		}
		var tok []byte
		u := s.base + "/authn-jwt/" + url.PathEscape(cfg.ServiceID) + "/" + url.PathEscape(cfg.Account) + "/authenticate"
		err = do(ctx, s.client, call{method: http.MethodPost, url: u, form: url.Values{"jwt": {jwt}}.Encode(),
			header: http.Header{"Accept-Encoding": {"base64"}, "Accept": {"*/*"}}, raw: &tok})
		if err != nil {
			return "", 0, fmt.Errorf("conjur login: %w", err)
		}
		return strings.TrimSpace(string(tok)), conjurTokenTTL, nil
	}}
	return s, nil
}

func (s *conjurStore) authed(ctx context.Context, k call) error {
	for attempt := 0; ; attempt++ {
		tok, err := s.sess.get(ctx)
		if err != nil {
			return err
		}
		if k.header == nil {
			k.header = http.Header{}
		}
		k.header.Set("Authorization", `Token token="`+tok+`"`)
		err = do(ctx, s.client, k)
		if errors.Is(err, errDenied) && attempt == 0 {
			s.sess.drop()
			continue
		}
		return err
	}
}

func (s *conjurStore) Read(ctx context.Context, location string) ([]byte, error) {
	if location == "" || strings.Contains(location, "..") {
		return nil, fmt.Errorf("%w: location is not a variable id", ErrNotReadable)
	}
	var v []byte
	u := s.base + "/secrets/" + url.PathEscape(s.account) + "/variable/" + url.PathEscape(location)
	if err := s.authed(ctx, call{method: http.MethodGet, url: u, header: http.Header{"Accept": {"*/*"}}, raw: &v}); err != nil {
		return nil, readErr(err)
	}
	return v, nil
}

const conjurPage = 1000

// List pages through the account's variable resources: ids, creation times
// and annotations, never a value.
func (s *conjurStore) List(ctx context.Context) ([]Entry, error) {
	prefix := s.account + ":variable:"
	var out []Entry
	for offset := 0; offset < maxEntries; offset += conjurPage {
		var page []struct {
			ID          string    `json:"id"`
			CreatedAt   time.Time `json:"created_at"`
			Annotations []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"annotations"`
		}
		u := fmt.Sprintf("%s/resources/%s?kind=variable&limit=%d&offset=%d", s.base, url.PathEscape(s.account), conjurPage, offset)
		if err := s.authed(ctx, call{method: http.MethodGet, url: u, out: &page}); err != nil {
			return nil, listErr(err)
		}
		for _, r := range page {
			id, ok := strings.CutPrefix(r.ID, prefix)
			if !ok {
				continue
			}
			kv := make(map[string]string, len(r.Annotations))
			for _, a := range r.Annotations {
				kv[a.Name] = a.Value
			}
			out = append(out, Entry{Location: id, Created: r.CreatedAt, Tags: annotationTags(kv)})
		}
		if len(page) < conjurPage {
			break
		}
	}
	return out, nil
}

package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// The stores written on plain HTTP (vault, conjur, onepassword, doppler,
// infisical, bitwarden) share this file: one way to call an API, one way to
// keep only a status from a failure, one cached sign-in.

// ErrNotReadable is permanent: the secret is missing or this host may not read
// it upstream. Retrying will not help. The kube store keeps its own,
// ErrKubeNotReadable, which wraps nothing older callers relied on.
var ErrNotReadable = errors.New("secrets: secret not readable")

// TokenFunc returns a credential the host resolved, a token named by
// reference in its config. This package reads no host environment, so a
// store that needs a token is handed this rather than a name to look up.
type TokenFunc func(ctx context.Context) (string, error)

// maxResponse caps any one API response read into memory.
const maxResponse = 8 << 20

func defaultClient(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: 15 * time.Second}
}

// httpsBase checks a configured server address and trims its trailing slash.
func httpsBase(addr string) (string, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" {
		return "", fmt.Errorf("secrets: address %q: want https://host[:port][/path]", addr)
	}
	return strings.TrimSuffix(addr, "/"), nil
}

// call is one request. A 2xx decodes into out (when out is non-nil); a
// 401/403 is errDenied; a 404 is ErrNotReadable; anything else is
// ErrUnavailable. Only the status is kept: an API's message can quote the
// request.
type call struct {
	method string
	url    string
	header http.Header
	body   any    // JSON-encoded when non-nil
	form   string // sent as a form body when non-empty
	out    any
	raw    *[]byte // the body as bytes, for APIs that return a bare value
}

var errDenied = errors.New("secrets: denied")

func do(ctx context.Context, c *http.Client, k call) error {
	var body io.Reader
	switch {
	case k.body != nil:
		b, err := json.Marshal(k.body)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	case k.form != "":
		body = strings.NewReader(k.form)
	}
	req, err := http.NewRequestWithContext(ctx, k.method, k.url, body)
	if err != nil {
		return fmt.Errorf("secrets: request: %w", err)
	}
	for h, vs := range k.header {
		for _, v := range vs {
			req.Header.Add(h, v)
		}
	}
	switch {
	case k.body != nil:
		req.Header.Set("Content-Type", "application/json")
	case k.form != "":
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrUnavailable, req.URL.Host)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("%w (status %d)", errDenied, resp.StatusCode)
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w (status %d)", ErrNotReadable, resp.StatusCode)
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("%w (status %d)", ErrUnavailable, resp.StatusCode)
	}
	r := io.LimitReader(resp.Body, maxResponse)
	if k.raw != nil {
		b, err := io.ReadAll(r)
		if err != nil {
			return fmt.Errorf("%w: read: %w", ErrUnavailable, err)
		}
		*k.raw = b
		return nil
	}
	if k.out == nil {
		return nil
	}
	if err := json.NewDecoder(r).Decode(k.out); err != nil {
		return fmt.Errorf("%w: decode: %w", ErrUnavailable, err)
	}
	return nil
}

// readErr maps a denied read to ErrNotReadable; listErr maps a denied list
// to ErrListDenied. Both leave ErrUnavailable as it is.
func readErr(err error) error {
	if errors.Is(err, errDenied) {
		return fmt.Errorf("%w: %w", ErrNotReadable, err)
	}
	return err
}

func listErr(err error) error {
	if errors.Is(err, errDenied) {
		return ErrListDenied
	}
	return err
}

// session caches a sign-in until shortly before it expires. login returns
// the token and how long it lives; zero means the store's default.
type session struct {
	mu      sync.Mutex
	token   string
	expires time.Time
	login   func(ctx context.Context) (string, time.Duration, error)
	now     func() time.Time
}

const sessionSlack = 30 * time.Second

func (s *session) get(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now
	if s.now != nil {
		now = s.now
	}
	if s.token != "" && now().Before(s.expires) {
		return s.token, nil
	}
	tok, ttl, err := s.login(ctx)
	if err != nil {
		return "", err
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	s.token, s.expires = tok, now().Add(ttl-sessionSlack)
	return tok, nil
}

// drop forgets the token, so the next call signs in again: a 403 after a
// revoked or rotated sign-in heals on retry.
func (s *session) drop() {
	s.mu.Lock()
	s.token = ""
	s.mu.Unlock()
}

// fileToken reads a projected service account token, re-read per sign-in
// because the kubelet rotates it.
func fileToken(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the projected token path from config
	if err != nil {
		return "", fmt.Errorf("%w: token file: %w", ErrUnavailable, err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("%w: token file %s is empty", ErrUnavailable, path)
	}
	return t, nil
}

// annotationTags keeps the armornet- keys of free-form metadata, as kube
// annotations do: such metadata often holds free text.
func annotationTags(kv map[string]string) map[string]string {
	var out map[string]string
	for k, v := range kv {
		if strings.HasPrefix(k, "armornet-") {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

// maxEntries bounds one List from a store that pages or walks a tree, so a
// huge or cyclic store cannot hold a relay forever. A host caps what it
// sends separately.
const maxEntries = 20000

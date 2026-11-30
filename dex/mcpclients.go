package dex

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	dexstorage "github.com/ArmornetIO/axa/internal/dex/storage"
)

const (
	// publicSecret stands in for the secret of a public client that
	// authenticates with none: Dex demands one on refresh. It is never
	// stored (stored secrets are argon2id hashes), so nothing else matches it.
	publicSecret = "\x00public-client"
	// peerSecret is a resource peer's: a resource never authenticates.
	peerSecret = "\x00resource-peer"

	// registeredClientPrefix marks a client created by dynamic registration,
	// so the wrappers can hold it to PKCE and public grants by its id alone.
	registeredClientPrefix = "mcp-client-"

	metadataTimeout    = 5 * time.Second
	metadataMaxBytes   = 64 << 10
	metadataMaxAge     = 24 * time.Hour
	metadataDefaultAge = 5 * time.Minute
	// metadataMaxEntries bounds the cache: anyone can mint document URLs.
	metadataMaxEntries = 1024
)

var errMetadataTooLarge = errors.New("document exceeds 64 KiB")

// mcpClients serves the clients an MCP sign-in names that nobody stored: a
// client ID metadata document's URL, and each registered resource as the peer
// Dex's cross-client audience needs. Stored clients pass through.
type mcpClients struct {
	dexstorage.Storage
	resources MCPResources
	docs      *clientMetadataCache
}

func newMCPClients(inner dexstorage.Storage, resources MCPResources, dial func(network, address string, c syscall.RawConn) error) mcpClients {
	return mcpClients{
		Storage:   inner,
		resources: resources,
		docs:      newClientMetadataCache(newMetadataClient(dial)),
	}
}

func (s mcpClients) GetClient(ctx context.Context, id string) (dexstorage.Client, error) {
	switch {
	case isHTTPURL(id) && s.resources.Known(ctx, id):
		return resourcePeer(id, requesterFrom(ctx)), nil
	case strings.HasPrefix(id, "https://"):
		return s.docs.get(ctx, id)
	}
	c, err := s.Storage.GetClient(ctx, id)
	if err == nil && c.Public && strings.HasPrefix(id, registeredClientPrefix) {
		c.Secret = publicSecret
	}
	return c, err
}

func (s mcpClients) VerifyClientSecret(stored, plaintext string) bool {
	switch stored {
	case publicSecret:
		return plaintext == ""
	case peerSecret:
		return false
	}
	return verifyClientSecret(s.Storage, stored, plaintext)
}

// resourcePeer trusts whichever client is asking: any client a user signs in
// may hold a token for a registered resource, and the resource server decides
// what that user may do there. Dex only accepts a peer that lists the client.
func resourcePeer(uri, requester string) dexstorage.Client {
	c := dexstorage.Client{ID: uri, Secret: peerSecret, Name: uri}
	if requester != "" && requester != uri {
		c.TrustedPeers = []string{requester}
	}
	return c
}

// isMCPClient: the clients held to S256 PKCE and the public grants.
func isMCPClient(id string) bool {
	return strings.HasPrefix(id, "https://") || strings.HasPrefix(id, registeredClientPrefix)
}

func isHTTPURL(id string) bool {
	return strings.HasPrefix(id, "https://") || strings.HasPrefix(id, "http://")
}

// requesterKey carries the client a request names down to GetClient, the one
// place a resource peer is built and the only one that cannot see the request.
type requesterKey struct{}

func withRequester(ctx context.Context, clientID string) context.Context {
	return context.WithValue(ctx, requesterKey{}, clientID)
}

func requesterFrom(ctx context.Context) string {
	id, _ := ctx.Value(requesterKey{}).(string)
	return id
}

// validRedirectURI: https anywhere, http only on loopback (RFC 8252 §7.3).
func validRedirectURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Fragment != "" || u.User != nil || u.Host == "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		if h == "localhost" {
			return true
		}
		a, err := netip.ParseAddr(h)
		return err == nil && a.IsLoopback()
	}
	return false
}

type clientMetadataCache struct {
	client *http.Client
	now    func() time.Time

	mu   sync.Mutex
	docs map[string]cachedClient
}

type cachedClient struct {
	client dexstorage.Client
	until  time.Time
}

func newClientMetadataCache(c *http.Client) *clientMetadataCache {
	return &clientMetadataCache{client: c, now: time.Now, docs: map[string]cachedClient{}}
}

// newMetadataClient dials through dial, or public addresses only when the host
// set none: the document URL is chosen by whoever starts a sign-in. No proxy,
// which would dial for us past the check, and no redirects, which would move
// the document off the URL it must name.
func newMetadataClient(dial func(network, address string, c syscall.RawConn) error) *http.Client {
	if dial == nil {
		dial = publicOnly
	}
	d := &net.Dialer{Timeout: metadataTimeout, Control: dial}
	return &http.Client{
		Timeout: metadataTimeout,
		Transport: &http.Transport{
			DialContext:         d.DialContext,
			TLSHandshakeTimeout: metadataTimeout,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        16,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func publicOnly(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return err
	}
	a = a.Unmap()
	// 100.64.0.0/10 is carrier-grade NAT (RFC 6598), private in practice.
	if !a.IsGlobalUnicast() || a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a) {
		return fmt.Errorf("dex: %s is not a public address", a)
	}
	return nil
}

// get answers ErrNotFound for any document it refuses, so Dex reports an
// unknown client rather than a database error.
func (c *clientMetadataCache) get(ctx context.Context, id string) (dexstorage.Client, error) {
	now := c.now()
	c.mu.Lock()
	e, ok := c.docs[id]
	c.mu.Unlock()
	if ok && now.Before(e.until) {
		return e.client, nil
	}
	cl, ttl, err := c.fetch(ctx, id, now)
	if err != nil {
		slog.WarnContext(ctx, "dex: client metadata document refused", "client_id", id, "err", err)
		return dexstorage.Client{}, dexstorage.ErrNotFound
	}
	if ttl > 0 {
		c.store(id, cachedClient{cl, now.Add(ttl)}, now)
	}
	return cl, nil
}

func (c *clientMetadataCache) store(id string, e cachedClient, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.docs) >= metadataMaxEntries {
		for k, old := range c.docs {
			if !now.Before(old.until) {
				delete(c.docs, k)
			}
		}
		// Still full: drop any; a miss costs only a refetch.
		for k := range c.docs {
			if len(c.docs) < metadataMaxEntries {
				break
			}
			delete(c.docs, k)
		}
	}
	c.docs[id] = e
}

func (c *clientMetadataCache) fetch(ctx context.Context, id string, now time.Time) (dexstorage.Client, time.Duration, error) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Path == "" || u.Path == "/" {
		return dexstorage.Client{}, 0, errors.New("client_id is not an https URL with a path")
	}
	ctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, id, nil)
	if err != nil {
		return dexstorage.Client{}, 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return dexstorage.Client{}, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return dexstorage.Client{}, 0, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, metadataMaxBytes+1))
	if err != nil {
		return dexstorage.Client{}, 0, err
	}
	if len(body) > metadataMaxBytes {
		return dexstorage.Client{}, 0, errMetadataTooLarge
	}
	var doc struct {
		ClientID                string   `json:"client_id"`
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return dexstorage.Client{}, 0, fmt.Errorf("not a JSON object: %w", err)
	}
	switch {
	case doc.ClientID != id:
		return dexstorage.Client{}, 0, fmt.Errorf("document names client_id %q", doc.ClientID)
	case doc.ClientName == "" || len(doc.RedirectURIs) == 0:
		return dexstorage.Client{}, 0, errors.New("client_name and redirect_uris are required")
	case doc.TokenEndpointAuthMethod != "" && doc.TokenEndpointAuthMethod != "none":
		return dexstorage.Client{}, 0, fmt.Errorf("token_endpoint_auth_method %q: only public clients are supported", doc.TokenEndpointAuthMethod)
	}
	for _, r := range doc.RedirectURIs {
		if !validRedirectURI(r) {
			return dexstorage.Client{}, 0, fmt.Errorf("redirect_uri %q is neither https nor loopback http", r)
		}
	}
	return dexstorage.Client{
		ID:           id,
		Secret:       publicSecret,
		RedirectURIs: doc.RedirectURIs,
		Public:       true,
		Name:         doc.ClientName,
	}, cacheLifetime(resp.Header, now), nil
}

// cacheLifetime follows the response's own cache headers, at most 24 h; a
// document that sets none is kept a few minutes, so one sign-in's several
// lookups fetch it once.
func cacheLifetime(h http.Header, now time.Time) time.Duration {
	ttl, set := time.Duration(0), false
	for _, d := range strings.Split(h.Get("Cache-Control"), ",") {
		d = strings.ToLower(strings.TrimSpace(d))
		switch {
		case d == "no-store" || d == "no-cache":
			return 0
		case strings.HasPrefix(d, "max-age="):
			if n, err := strconv.Atoi(d[len("max-age="):]); err == nil {
				ttl, set = time.Duration(n)*time.Second, true
			}
		}
	}
	if !set {
		exp, err := http.ParseTime(h.Get("Expires"))
		if err != nil {
			return metadataDefaultAge
		}
		ttl = exp.Sub(now)
	}
	return max(0, min(ttl, metadataMaxAge))
}

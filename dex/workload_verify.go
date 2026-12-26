package dex

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/internal/dex/pkg/httpclient"
	"github.com/coreos/go-oidc/v3/oidc"
	jose "github.com/go-jose/go-jose/v4"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

const (
	maxWorkloadToken = 16 << 10
	// maxIssuerDoc bounds what an org-controlled issuer can make us buffer.
	maxIssuerDoc = 1 << 20

	jwksDefaultLife = time.Hour
	jwksMinLife     = 5 * time.Minute
	jwksMaxLife     = 24 * time.Hour
	// jwksRefetchEvery stops a stream of made-up kids from turning us into a
	// load generator against the org's IdP (go-oidc has no such floor).
	jwksRefetchEvery   = time.Minute
	issuerFetchTimeout = 10 * time.Second
)

// workloadAlgs is set explicitly, never taken from discovery or the token
// header, so HS* (key confusion) and none can't be negotiated in (RFC 8725 §3.1).
var workloadAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512,
	jose.ES256, jose.ES384, jose.ES512,
	jose.EdDSA,
}

var workloadAlgNames = func() []string {
	out := make([]string, len(workloadAlgs))
	for i, a := range workloadAlgs {
		out[i] = string(a)
	}
	return out
}()

// verifyError carries the metric reason up through go-oidc, whose wrapping
// (%v) would otherwise lose it.
type verifyError struct {
	reason verifyReason
	err    error
}

func (e *verifyError) Error() string {
	return "dex: workload token refused (" + string(e.reason) + "): " + e.err.Error()
}
func (e *verifyError) Unwrap() error { return e.err }

func refuse(reason verifyReason, format string, args ...any) error {
	return &verifyError{reason: reason, err: fmt.Errorf(format, args...)}
}

// upstreamVerifier checks an org IdP's JWT against the OIDC connector it names.
type upstreamVerifier struct {
	conns *connectorStore
	// secure requires an https issuer, as deviceGate does: issuer URLs are
	// org-controlled.
	secure bool
	now    func() time.Time
	rec    workloadRecorder

	// The client is built on first use, after New has set the fork's
	// DialControl, so every fetch goes through safedial.
	clientOnce sync.Once
	client     *http.Client
	clientErr  error

	mu sync.Mutex
	// issuers is keyed by issuer URL alone: keys belong to the issuer, the
	// refetch limit is per issuer, and a connector whose issuer changes lands
	// on a fresh entry.
	issuers map[string]*issuerKeys
}

func newUpstreamVerifier(conns *connectorStore, secure bool) *upstreamVerifier {
	return &upstreamVerifier{conns: conns, secure: secure, now: time.Now, rec: noopRecorder{}}
}

// Verify returns the verified upstream claims for raw, a JWT the connector's
// issuer signed. On failure the attempt still names the connector, so the host
// can record it.
func (v *upstreamVerifier) Verify(ctx context.Context, connectorID, raw string) (WorkloadAttempt, error) {
	began := time.Now()
	a := WorkloadAttempt{ConnectorID: connectorID}
	tok, err := v.verify(ctx, connectorID, raw)
	if err != nil {
		reason := verifyReasonClaims
		var ve *verifyError
		if errors.As(err, &ve) {
			reason = ve.reason
		}
		v.rec.verifyFailed(ctx, reason)
		v.rec.verifyDone(ctx, verifyFail, time.Since(began))
		a.Err = err
		return a, err
	}
	v.rec.verifyDone(ctx, verifyOK, time.Since(began))
	a.Subject, a.Audience, a.Expiry = tok.Subject, tok.Audience, tok.Expiry
	// A groups claim of any other shape is no groups: a token is not refused
	// over a claim the host may never use.
	var groups struct {
		Groups []string `json:"groups"`
	}
	if tok.Claims(&groups) == nil {
		a.Groups = groups.Groups
	}
	var email struct {
		Email    string `json:"email"`
		Verified bool   `json:"email_verified"`
	}
	if tok.Claims(&email) == nil && email.Verified {
		a.Email = email.Email
	}
	return a, nil
}

func (v *upstreamVerifier) verify(ctx context.Context, connectorID, raw string) (*oidc.IDToken, error) {
	if len(raw) > maxWorkloadToken {
		return nil, refuse(verifyReasonSize, "token is %d bytes, over %d", len(raw), maxWorkloadToken)
	}
	if err := checkWorkloadHeader(raw); err != nil {
		return nil, err
	}
	issuer, err := v.issuerFor(ctx, connectorID)
	if err != nil {
		return nil, err
	}
	ks := &workloadKeySet{v: v, keys: v.issuerKeys(issuer), connectorID: connectorID}
	tok, err := oidc.NewVerifier(issuer, ks, &oidc.Config{
		// The audience is the host's to check against the binding.
		SkipClientIDCheck:    true,
		SupportedSigningAlgs: workloadAlgNames,
		Now:                  v.now,
	}).Verify(ctx, raw)
	if err != nil {
		if ks.failed != nil {
			return nil, ks.failed
		}
		return nil, refuse(verifyReasonClaims, "%v", err)
	}
	// The binding is looked up by subject; an empty one must never match.
	if tok.Subject == "" {
		return nil, refuse(verifyReasonClaims, "token has no sub")
	}
	return tok, nil
}

// checkWorkloadHeader refuses on the header alone, before any key is fetched:
// JWE and JWS JSON serialization (anything but three segments), an alg off the
// allowlist, and a typ naming another kind of token (RFC 8725 §3.11).
func checkWorkloadHeader(raw string) error {
	if strings.Count(raw, ".") != 2 {
		return refuse(verifyReasonMalformed, "not a JWS compact token")
	}
	seg, _, _ := strings.Cut(raw, ".")
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return refuse(verifyReasonMalformed, "header: %v", err)
	}
	var h struct {
		Alg string  `json:"alg"`
		Typ *string `json:"typ"`
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return refuse(verifyReasonMalformed, "header: %v", err)
	}
	if !slices.Contains(workloadAlgs, jose.SignatureAlgorithm(h.Alg)) {
		return refuse(verifyReasonAlg, "alg %q is not allowed", h.Alg)
	}
	if h.Typ != nil {
		// RFC 7515 §4.1.9: compare case-insensitively, "application/" optional.
		typ := strings.ToLower(*h.Typ)
		typ = strings.TrimPrefix(typ, "application/")
		if typ != "jwt" && typ != "at+jwt" {
			return refuse(verifyReasonTyp, "typ %q is not a JWT access or ID token", *h.Typ)
		}
	}
	if _, err := jose.ParseSignedCompact(raw, workloadAlgs); err != nil {
		return refuse(verifyReasonMalformed, "%v", err)
	}
	return nil
}

func (v *upstreamVerifier) issuerFor(ctx context.Context, connectorID string) (string, error) {
	c, err := v.conns.Get(ctx, connectorID)
	if err != nil {
		return "", refuse(verifyReasonConnector, "connector %q: %v", connectorID, err)
	}
	if typ := axa.ConnectorType(c.Config); typ != "oidc" {
		return "", refuse(verifyReasonConnector, "connector %q is %q, not oidc", connectorID, typ)
	}
	op, ok := c.Config.(axa.OpaqueConnectorConfig)
	if !ok {
		return "", refuse(verifyReasonConnector, "connector %q: unexpected config %T", connectorID, c.Config)
	}
	var cfg struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(op.RawConfig, &cfg); err != nil || cfg.Issuer == "" {
		return "", refuse(verifyReasonConnector, "connector %q has no issuer", connectorID)
	}
	if err := v.checkScheme(cfg.Issuer); err != nil {
		return "", refuse(verifyReasonConnector, "connector %q issuer: %v", connectorID, err)
	}
	return cfg.Issuer, nil
}

func (v *upstreamVerifier) checkScheme(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme == "https" || (!v.secure && u.Scheme == "http") {
		return nil
	}
	return fmt.Errorf("scheme %q not allowed", u.Scheme)
}

func (v *upstreamVerifier) issuerKeys(issuer string) *issuerKeys {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.issuers == nil {
		v.issuers = map[string]*issuerKeys{}
	}
	e, ok := v.issuers[issuer]
	if !ok {
		e = &issuerKeys{issuer: issuer}
		v.issuers[issuer] = e
	}
	return e
}

func (v *upstreamVerifier) httpClient() (*http.Client, error) {
	v.clientOnce.Do(func() {
		c, err := httpclient.NewHTTPClient(nil, false)
		if err != nil {
			v.clientErr = err
			return
		}
		c.Transport = otelhttp.NewTransport(c.Transport)
		v.client = c
	})
	return v.client, v.clientErr
}

// issuerKeys is one issuer's cached key set. A failed fetch leaves it as it
// was, so failures are never cached; fetched still advances, so a dead issuer
// is retried at most once a minute.
type issuerKeys struct {
	issuer string

	mu       sync.Mutex
	keys     []jose.JSONWebKey
	weak     map[string]bool // kids dropped for strength, so a token naming one says why
	expires  time.Time       // zero until a fetch succeeds
	fetched  time.Time       // last attempt, success or not
	inflight chan struct{}
}

type keySnapshot struct {
	keys []jose.JSONWebKey
	weak map[string]bool
}

func (e *issuerKeys) knows(kid string) bool {
	if e.weak[kid] {
		return true
	}
	return slices.ContainsFunc(e.keys, func(k jose.JSONWebKey) bool { return k.KeyID == kid })
}

// get returns the usable keys, fetching on first use, on expiry, or once for
// a kid it hasn't seen (OIDC Core §10.1.1). Concurrent callers share a fetch.
func (e *issuerKeys) get(ctx context.Context, v *upstreamVerifier, connectorID, kid string) (keySnapshot, error) {
	e.mu.Lock()
	for e.inflight != nil {
		ch := e.inflight
		e.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return keySnapshot{}, ctx.Err()
		}
		e.mu.Lock()
	}
	now := v.now()
	var trigger jwksTrigger
	switch {
	case e.expires.IsZero():
		trigger = jwksFirst
	case !now.Before(e.expires):
		trigger = jwksExpired
	case kid != "" && !e.knows(kid):
		trigger = jwksUnknownKid
	default:
		snap := keySnapshot{keys: e.keys, weak: e.weak}
		e.mu.Unlock()
		return snap, nil
	}
	if !e.fetched.IsZero() && now.Sub(e.fetched) < jwksRefetchEvery {
		live := !e.expires.IsZero() && now.Before(e.expires)
		snap := keySnapshot{keys: e.keys, weak: e.weak}
		e.mu.Unlock()
		v.rec.jwksFetched(ctx, jwksRateLimited, trigger)
		if !live {
			return keySnapshot{}, errors.New("no live keys and refetch is rate limited")
		}
		return snap, nil
	}
	e.fetched = now
	ch := make(chan struct{})
	e.inflight = ch
	e.mu.Unlock()

	// Waiters share this fetch, so one caller hanging up must not fail theirs.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), issuerFetchTimeout)
	keys, weak, life, err := v.fetchKeys(fctx, e.issuer)
	cancel()

	e.mu.Lock()
	if err == nil {
		e.keys, e.weak, e.expires = keys, weak, now.Add(life)
	}
	e.inflight = nil
	close(ch)
	live := !e.expires.IsZero() && now.Before(e.expires)
	snap := keySnapshot{keys: e.keys, weak: e.weak}
	e.mu.Unlock()

	if err != nil {
		v.rec.jwksFetched(ctx, jwksError, trigger)
		host := e.issuer
		if u, perr := url.Parse(e.issuer); perr == nil {
			host = u.Host
		}
		// Fetches are at most one a minute per issuer, which rate-limits this.
		slog.WarnContext(ctx, "dex: workload jwks fetch failed",
			"connector_id", connectorID, "issuer_host", host, "err", err)
		if !live {
			return keySnapshot{}, err
		}
		return snap, nil
	}
	v.rec.jwksFetched(ctx, jwksOK, trigger)
	return snap, nil
}

// fetchKeys reads discovery then the JWKS. Discovery is refetched with the
// keys, so it shares their lifetime.
func (v *upstreamVerifier) fetchKeys(ctx context.Context, issuer string) ([]jose.JSONWebKey, map[string]bool, time.Duration, error) {
	client, err := v.httpClient()
	if err != nil {
		return nil, nil, 0, err
	}
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if _, err := getIssuerJSON(ctx, client, strings.TrimSuffix(issuer, "/")+"/.well-known/openid-configuration", &disc); err != nil {
		return nil, nil, 0, fmt.Errorf("discovery: %w", err)
	}
	// OIDC Discovery §4.3: a mismatch means the document isn't this issuer's.
	if disc.Issuer != issuer {
		return nil, nil, 0, fmt.Errorf("discovery issuer %q does not match %q", disc.Issuer, issuer)
	}
	if disc.JWKSURI == "" {
		return nil, nil, 0, errors.New("discovery has no jwks_uri")
	}
	if err := v.checkScheme(disc.JWKSURI); err != nil {
		return nil, nil, 0, fmt.Errorf("jwks_uri: %w", err)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	hdr, err := getIssuerJSON(ctx, client, disc.JWKSURI, &set)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("jwks: %w", err)
	}
	var keys []jose.JSONWebKey
	weak := map[string]bool{}
	for _, raw := range set.Keys {
		// One key go-jose can't parse must not cost the issuer its others.
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(raw); err != nil || !k.Valid() {
			continue
		}
		k = k.Public()
		if !k.Valid() || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if !strongKey(k.Key) {
			if k.KeyID != "" {
				weak[k.KeyID] = true
			}
			continue
		}
		keys = append(keys, k)
	}
	return keys, weak, jwksLifetime(hdr.Get("Cache-Control")), nil
}

func getIssuerJSON(ctx context.Context, client *http.Client, u string, out any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIssuerDoc+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxIssuerDoc {
		return nil, fmt.Errorf("document over %d bytes", maxIssuerDoc)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return nil, err
	}
	return resp.Header, nil
}

// jwksLifetime follows the JWKS response's max-age (RFC 9111), clamped so a
// revoked key can't live past a day and a tiny max-age can't make us poll.
func jwksLifetime(cacheControl string) time.Duration {
	for _, d := range strings.Split(cacheControl, ",") {
		name, val, _ := strings.Cut(strings.TrimSpace(d), "=")
		if !strings.EqualFold(name, "max-age") {
			continue
		}
		n, err := strconv.ParseInt(strings.Trim(val, `"`), 10, 64)
		if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(val, "-") {
			n, err = math.MaxInt64, nil
		}
		if err != nil || n < 0 {
			return jwksDefaultLife
		}
		if n > int64(jwksMaxLife/time.Second) {
			return jwksMaxLife
		}
		return max(time.Duration(n)*time.Second, jwksMinLife)
	}
	return jwksDefaultLife
}

// strongKey applies RFC 8725 §3.5. Symmetric keys never qualify: a JWKS has
// no business serving one.
func strongKey(key any) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return true
		}
		return false
	case ed25519.PublicKey:
		return true
	}
	return false
}

// workloadKeySet is go-oidc's seam for a custom key source, built per
// verification so it can report why the signature step failed.
type workloadKeySet struct {
	v           *upstreamVerifier
	keys        *issuerKeys
	connectorID string
	failed      error
}

var _ oidc.KeySet = (*workloadKeySet)(nil)

func (s *workloadKeySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(raw, workloadAlgs)
	if err != nil || len(jws.Signatures) != 1 {
		s.failed = refuse(verifyReasonMalformed, "not a single-signature JWS")
		return nil, s.failed
	}
	h := jws.Signatures[0].Header
	snap, err := s.keys.get(ctx, s.v, s.connectorID, h.KeyID)
	if err != nil {
		s.failed = refuse(verifyReasonIssuerUnreachable, "keys: %v", err)
		return nil, s.failed
	}
	if h.KeyID != "" && snap.weak[h.KeyID] {
		s.failed = refuse(verifyReasonWeakKey, "signing key is below the strength floor")
		return nil, s.failed
	}
	for _, k := range snap.keys {
		if h.KeyID != "" && k.KeyID != h.KeyID {
			continue
		}
		// A key pinned to one alg is used for that alg only (RFC 8725 §3.1).
		if k.Algorithm != "" && k.Algorithm != h.Algorithm {
			continue
		}
		if payload, err := jws.Verify(k.Key); err == nil {
			return payload, nil
		}
	}
	s.failed = refuse(verifyReasonSignature, "no issuer key verifies the signature")
	return nil, s.failed
}

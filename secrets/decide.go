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
	"time"
)

// DecidePath is where DecideHandler is meant to be mounted and where a
// RemoteConfig.URL usually ends.
const DecidePath = "/v1/secrets/decide"

// maxDecideBody bounds a request and a reply: both are one small JSON object.
const maxDecideBody = 4 << 10

const (
	verdictPermit = "permit"
	verdictRefuse = "refuse"
)

type decideCaller struct {
	Kind    CallerKind `json:"kind"`
	Subject string     `json:"subject"`
	Org     string     `json:"org,omitempty"`
	Pod     string     `json:"pod,omitempty"`
}

type decideRequest struct {
	Caller decideCaller `json:"caller"`
	Secret string       `json:"secret"`
}

type decideReply struct {
	Verdict string `json:"verdict"`
}

// DecideHandler answers POST DecidePath from g, for a broker that keeps its
// policy in another process (NewRemoteGrants is its client). v proves the
// asking broker, not the caller the question is about: the broker already
// proved that caller, and is trusted to name it. When v proves an org for the
// broker, that org replaces the request's, so a broker can only ask about
// callers in its own org.
//
// Every error body is a fixed string. Nothing from the request, the verifier
// or g is echoed.
func DecideHandler(g Grants, v Verifier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		asker, err := v.Verify(r.Context(), token)
		switch {
		case errors.Is(err, ErrUnavailable):
			decideUnavailable(w)
			return
		case err != nil:
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req decideRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxDecideBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || dec.More() ||
			(req.Caller.Kind != Workload && req.Caller.Kind != Agent) ||
			req.Caller.Subject == "" || !ValidName(req.Secret) {
			http.Error(w, "malformed request", http.StatusBadRequest)
			return
		}
		c := Caller(req.Caller)
		if asker.Org != "" {
			c.Org = asker.Org
		}
		verdict := verdictPermit
		switch err := g.Allowed(r.Context(), c, req.Secret); {
		case err == nil:
		case errors.Is(err, ErrRefused):
			verdict = verdictRefuse
		default:
			decideUnavailable(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(decideReply{Verdict: verdict})
	})
}

func decideUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, "unavailable, retry later", http.StatusServiceUnavailable)
}

// RemoteConfig is where a broker asks for its decisions.
type RemoteConfig struct {
	// URL of a DecideHandler. https only: the request carries the broker's
	// token and names callers and secrets.
	URL string
	// TokenFile holds the broker's own bearer token. It is re-read on every
	// ask, so a rotated token needs no restart.
	TokenFile string
	// Client makes the request. nil is a client with a 5s timeout that follows
	// no redirect.
	Client *http.Client
}

type remoteGrants struct {
	url       string
	tokenFile string
	client    *http.Client
}

// NewRemoteGrants is a Grants that asks a DecideHandler. Everything that is
// not a clean permit or refusal is ErrUnavailable. It never retries: the
// broker's caller already does.
func NewRemoteGrants(cfg RemoteConfig) (Grants, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("secrets: remote grants URL must be https")
	}
	if cfg.TokenFile == "" {
		return nil, errors.New("secrets: remote grants TokenFile is required")
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{
			Timeout: 5 * time.Second,
			// A redirect would carry the question somewhere the config did
			// not name.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &remoteGrants{url: u.String(), tokenFile: cfg.TokenFile, client: client}, nil
}

func (g *remoteGrants) Allowed(ctx context.Context, c Caller, name string) error {
	// Errors below wrap ErrUnavailable with a fixed reason only: a transport
	// error can quote the URL, and the file error the token's path.
	token, err := os.ReadFile(g.tokenFile) // #nosec G703 -- the projected token path from the operator's config
	if err != nil {
		return fmt.Errorf("%w: policy token unreadable", ErrUnavailable)
	}
	body, err := json.Marshal(decideRequest{Caller: decideCaller(c), Secret: name}) // #nosec G117 -- the request names a secret; it carries no value
	if err != nil {
		return fmt.Errorf("%w: policy request", ErrUnavailable)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(body)) // #nosec G704 -- the policy endpoint from the operator's config
	if err != nil {
		return fmt.Errorf("%w: policy request", ErrUnavailable)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req) // #nosec G704 -- the policy endpoint from the operator's config; redirects are refused
	if err != nil {
		return fmt.Errorf("%w: policy unreachable", ErrUnavailable)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: policy answered %d", ErrUnavailable, resp.StatusCode)
	}
	var reply decideReply
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxDecideBody)).Decode(&reply); err != nil {
		return fmt.Errorf("%w: policy reply", ErrUnavailable)
	}
	switch reply.Verdict {
	case verdictPermit:
		return nil
	case verdictRefuse:
		return ErrRefused
	default:
		return fmt.Errorf("%w: policy reply", ErrUnavailable)
	}
}

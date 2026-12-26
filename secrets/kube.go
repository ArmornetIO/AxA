package secrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// KubeConfig proves in-cluster callers with the Kubernetes TokenReview API.
// Paths and URLs come from the host: this package reads no environment.
type KubeConfig struct {
	// Server is the API server, e.g. https://kubernetes.default.svc.
	Server string
	// TokenPath is the broker host's own service account token, re-read per call
	// because the kubelet rotates it.
	TokenPath string
	// CAPath is the API server's CA bundle.
	CAPath string
	// Audience every caller's token must carry, e.g. "secrets-broker".
	Audience string
	// Client is optional; nil builds one pinned to CAPath.
	Client *http.Client
}

// errBadToken is a refused caller credential. Its text never carries the
// token or the API server's message, which may quote it.
var errBadToken = errors.New("secrets: token refused")

const (
	saPrefix   = "system:serviceaccount:"
	podNameKey = "authentication.kubernetes.io/pod-name"
	reviewPath = "/apis/authentication.k8s.io/v1/tokenreviews"
	maxReview  = 1 << 20
)

type kubeVerifier struct {
	endpoint  string
	tokenPath string
	audience  string
	client    *http.Client
}

// NewKubeVerifier returns a Verifier backed by TokenReview. Verify's error
// wraps ErrUnavailable when TokenReview could not answer, which is not the
// caller's fault; any other error is a refused credential.
func NewKubeVerifier(cfg KubeConfig) (Verifier, error) {
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("secrets: kube server %q: want an https URL", cfg.Server)
	}
	if cfg.TokenPath == "" {
		return nil, errors.New("secrets: kube TokenPath is required")
	}
	if cfg.Audience == "" {
		return nil, errors.New("secrets: kube Audience is required")
	}
	client := cfg.Client
	if client == nil {
		if client, err = pinnedClient(cfg.CAPath); err != nil {
			return nil, err
		}
	}
	return &kubeVerifier{
		endpoint:  strings.TrimSuffix(cfg.Server, "/") + reviewPath,
		tokenPath: cfg.TokenPath,
		audience:  cfg.Audience,
		client:    client,
	}, nil
}

// pinnedClient trusts only the cluster CA. Its Transport is built rather than
// cloned from the default, whose proxy setting reads the environment.
func pinnedClient(caPath string) (*http.Client, error) {
	if caPath == "" {
		return nil, errors.New("secrets: kube CAPath is required when no Client is given")
	}
	pem, err := os.ReadFile(caPath) // #nosec G304 -- CA path from the operator's config
	if err != nil {
		return nil, fmt.Errorf("secrets: kube CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("secrets: kube CA %s: no certificates", caPath)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 5 * time.Second,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
		},
	}, nil
}

type tokenReview struct {
	APIVersion string       `json:"apiVersion"`
	Kind       string       `json:"kind"`
	Spec       reviewSpec   `json:"spec"`
	Status     reviewStatus `json:"status,omitzero"`
}

type reviewSpec struct {
	Token     string   `json:"token"`
	Audiences []string `json:"audiences"`
}

type reviewStatus struct {
	Authenticated bool     `json:"authenticated"`
	Audiences     []string `json:"audiences"`
	User          struct {
		Username string              `json:"username"`
		Extra    map[string][]string `json:"extra"`
	} `json:"user"`
}

func (v *kubeVerifier) Verify(ctx context.Context, token string) (Caller, error) {
	if token == "" {
		return Caller{}, fmt.Errorf("%w: empty", errBadToken)
	}
	own, err := ownToken(v.tokenPath)
	if err != nil {
		return Caller{}, err
	}

	body, err := json.Marshal(tokenReview{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenReview",
		Spec:       reviewSpec{Token: token, Audiences: []string{v.audience}},
	})
	if err != nil {
		return Caller{}, fmt.Errorf("secrets: tokenreview: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.endpoint, bytes.NewReader(body)) // #nosec G704 -- the cluster's TokenReview endpoint from config
	if err != nil {
		return Caller{}, fmt.Errorf("secrets: tokenreview: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+own)

	resp, err := v.client.Do(req) // #nosec G704 -- the cluster's TokenReview endpoint from config
	if err != nil {
		return Caller{}, fmt.Errorf("%w: tokenreview: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	// A non-2xx is the API server refusing this host (or failing), not a
	// verdict on the caller's token.
	if resp.StatusCode/100 != 2 {
		return Caller{}, fmt.Errorf("%w: tokenreview: status %d", ErrUnavailable, resp.StatusCode)
	}
	var tr tokenReview
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReview)).Decode(&tr); err != nil {
		return Caller{}, fmt.Errorf("%w: tokenreview: decode: %w", ErrUnavailable, err)
	}

	st := tr.Status
	if !st.Authenticated {
		return Caller{}, fmt.Errorf("%w: not authenticated", errBadToken)
	}
	// An authenticator that ignores spec.audiences returns none, and a token
	// minted for another audience must not pass for this one.
	if !slices.Contains(st.Audiences, v.audience) {
		return Caller{}, fmt.Errorf("%w: audience %q not granted", errBadToken, v.audience)
	}
	ns, sa, ok := parseServiceAccount(st.User.Username)
	if !ok {
		return Caller{}, fmt.Errorf("%w: not a service account", errBadToken)
	}
	// Only a pod-bound token is accepted: one minted by hand with
	// `kubectl create token` and bound to nothing outlives any workload.
	pods := st.User.Extra[podNameKey]
	if len(pods) == 0 || pods[0] == "" {
		return Caller{}, fmt.Errorf("%w: token is not bound to a pod", errBadToken)
	}
	return Caller{Kind: Workload, Subject: "ns/" + ns + "/sa/" + sa, Pod: pods[0]}, nil
}

// parseServiceAccount splits system:serviceaccount:<ns>:<name>. A separator
// in either part would let one subject impersonate another's grant.
func parseServiceAccount(user string) (ns, name string, ok bool) {
	rest, ok := strings.CutPrefix(user, saPrefix)
	if !ok {
		return "", "", false
	}
	ns, name, ok = strings.Cut(rest, ":")
	if !ok || ns == "" || name == "" || strings.ContainsAny(ns+name, ":/") {
		return "", "", false
	}
	return ns, name, true
}

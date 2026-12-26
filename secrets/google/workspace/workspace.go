// Package workspace builds the keyless Google credential chain: a host's own
// identity acts as a customer's service account through IAM, so no key is ever
// minted, stored or sent. The host supplies its base identity; this package
// never reads the environment.
package workspace

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/oauth2"
	"google.golang.org/api/impersonate"
	"google.golang.org/api/option"
)

// Config names who the chain ends as.
type Config struct {
	// ServiceAccount is the org's account the agent is trusted to act as.
	ServiceAccount string
	// Subject, when set, is the Workspace user the account acts for through
	// domain-wide delegation; empty means the account's own admin role.
	Subject string
	Scopes  []string
}

// Step is the hop of the chain that failed.
type Step string

const (
	StepImpersonate Step = "impersonate"
	// StepToken is the jwt-bearer exchange, reached only with a Subject: IAM
	// signed the assertion, so a refusal here is Workspace's delegation, not IAM.
	StepToken Step = "token"
	StepAPI   Step = "api"
)

// TokenSource acts as c.ServiceAccount from base: generateAccessToken without
// a Subject, signJwt and a jwt-bearer exchange with one. Steps is returned even
// on error, so the caller can still say which hop refused. next nil means the
// default transport.
func TokenSource(ctx context.Context, base oauth2.TokenSource, c Config, next http.RoundTripper) (oauth2.TokenSource, *Steps, error) {
	if next == nil {
		next = http.DefaultTransport
	}
	st := &Steps{next: next}
	ts, err := impersonate.CredentialsTokenSource(ctx, impersonate.CredentialsConfig{
		TargetPrincipal: c.ServiceAccount,
		Subject:         c.Subject,
		Scopes:          c.Scopes,
	}, option.WithHTTPClient(st.Client(base)))
	return ts, st, err
}

// Steps records the first hop that failed. The SDK words a refused signJwt and
// a refused token exchange alike, so the host a failing request went to is what
// tells the hops apart.
type Steps struct {
	next   http.RoundTripper
	mu     sync.Mutex
	failed Step
}

func (s *Steps) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := s.next.RoundTrip(req)
	if err != nil || resp.StatusCode >= 300 {
		s.mu.Lock()
		if s.failed == "" {
			s.failed = stepFor(req.URL.Host)
		}
		s.mu.Unlock()
	}
	return resp, err
}

// Failed is the first hop that failed, "" if none has.
func (s *Steps) Failed() Step {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

// Client authorizes with src and records through s, so API calls made with it
// land on the same record as the chain that minted src.
func (s *Steps) Client(src oauth2.TokenSource) *http.Client {
	return &http.Client{Transport: &oauth2.Transport{Source: src, Base: s}}
}

func stepFor(host string) Step {
	switch {
	case strings.HasPrefix(host, "iamcredentials."):
		return StepImpersonate
	case strings.HasPrefix(host, "oauth2."):
		return StepToken
	}
	return StepAPI
}

// Package auth0 answers what an Auth0 machine-to-machine application has been
// granted, for a host whose agents sign in with one. Auth0 has no groups for
// applications; what it has is the scopes each application is granted on an
// API, and those are what a host maps to relations.
package auth0

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	clientsSuffix = "@clients"
	maxBody       = 1 << 20
)

// Source reads the Auth0 Management API as an application granted
// read:client_grants.
type Source struct {
	// Domain is the tenant's: "example.us.auth0.com".
	Domain   string
	ClientID string
	// Secret is asked for each time a management token is fetched, so the
	// host's secret store stays the only place it is kept.
	Secret func(ctx context.Context) (string, error)
	// Audience is the identifier of the API whose grants count.
	Audience string
	// Client defaults to http.DefaultClient.
	Client *http.Client
	// BaseURL defaults to https://Domain.
	BaseURL string

	mu        sync.Mutex
	token     string
	replaceAt time.Time
}

// Scopes returns the scopes granted on Audience to the application that
// subject names. subject is an Auth0 token's sub, "<client_id>@clients"; any
// other shape is a user and is refused, so a person's token is never looked
// up as a machine.
func (s *Source) Scopes(ctx context.Context, subject string) ([]string, error) {
	clientID, ok := strings.CutSuffix(subject, clientsSuffix)
	if !ok || clientID == "" {
		return nil, errors.New("groups/auth0: subject is not a machine-to-machine application")
	}
	token, err := s.managementToken(ctx)
	if err != nil {
		return nil, err
	}
	q := url.Values{"client_id": {clientID}, "audience": {s.Audience}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base()+"/api/v2/client-grants?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	var grants []struct {
		ClientID string   `json:"client_id"`
		Audience string   `json:"audience"`
		Scope    []string `json:"scope"`
	}
	if err := s.do(req, &grants); err != nil {
		return nil, err
	}
	var out []string
	for _, g := range grants {
		// The filters are Auth0's to apply; a grant for another application
		// or API must not count if it comes back anyway.
		if g.ClientID == clientID && g.Audience == s.Audience {
			out = append(out, g.Scope...)
		}
	}
	return out, nil
}

func (s *Source) managementToken(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Now().Before(s.replaceAt) {
		return s.token, nil
	}
	if s.Secret == nil {
		return "", errors.New("groups/auth0: no secret")
	}
	secret, err := s.Secret(ctx)
	if err != nil {
		return "", fmt.Errorf("groups/auth0: secret: %w", err)
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {s.ClientID},
		"client_secret": {secret},
		// Always the tenant's own domain, whatever BaseURL a test points at.
		"audience": {"https://" + s.Domain + "/api/v2/"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base()+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := s.do(req, &body); err != nil {
		return "", err
	}
	if body.AccessToken == "" {
		return "", errors.New("groups/auth0: token response had no access_token")
	}
	s.token, s.replaceAt = body.AccessToken, time.Now().Add(time.Duration(body.ExpiresIn)*time.Second-time.Minute)
	return s.token, nil
}

func (s *Source) base() string {
	if s.BaseURL != "" {
		return strings.TrimRight(s.BaseURL, "/")
	}
	return "https://" + s.Domain
}

func (s *Source) do(req *http.Request, into any) error {
	client := s.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("groups/auth0: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// The body can echo the request; the status is enough to act on.
		return fmt.Errorf("groups/auth0: %s answered %d", req.URL.Path, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(into); err != nil {
		return fmt.Errorf("groups/auth0: decode: %w", err)
	}
	return nil
}

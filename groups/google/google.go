// Package google answers which Google Groups a workload is in, for a host
// whose agents sign in with a Google service account. A Google identity token
// carries no groups, so the host asks the directory, and reuses the answer for
// a few minutes so a fleet of agents refreshing tokens doesn't spend the
// Directory API quota.
package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Scope is what Client must be authorized for. The principal behind it needs
// an admin role that can read groups (Groups Reader is enough).
const Scope = "https://www.googleapis.com/auth/admin.directory.group.readonly"

const (
	defaultBaseURL = "https://admin.googleapis.com"
	// DefaultTTL is how long an answer is reused. Google takes minutes to
	// propagate a membership change itself, so five more is the same order.
	DefaultTTL = 5 * time.Minute
	// maxPages bounds one lookup, nested groups included, at 50 directory
	// calls, so a directory that keeps handing back pages or groups cannot
	// hold a sign-in open.
	maxPages = 50
	maxBody  = 1 << 20
)

// Source reads the Admin SDK Directory API. Use it by pointer: it holds the
// cache.
type Source struct {
	// Client carries the credential. On Google Cloud, application default
	// credentials need no key file.
	Client *http.Client
	// BaseURL defaults to the public endpoint.
	BaseURL string
	// TTL defaults to DefaultTTL.
	TTL time.Duration

	mu    sync.Mutex
	cache map[string]entry
}

type entry struct {
	groups []string
	until  time.Time
}

// Groups returns the address of every group email is in, directly or through
// a group inside a group. An empty email is an error, never "no groups": the
// caller could not say who to look up. Errors are not cached.
func (s *Source) Groups(ctx context.Context, email string) ([]string, error) {
	if email == "" {
		return nil, errors.New("groups/google: no verified email to look up")
	}
	if s.Client == nil {
		return nil, errors.New("groups/google: no client")
	}
	now := time.Now()
	s.mu.Lock()
	e, ok := s.cache[email]
	s.mu.Unlock()
	if ok && now.Before(e.until) {
		return slices.Clone(e.groups), nil
	}
	groups, err := s.walk(ctx, email)
	if err != nil {
		return nil, err
	}
	ttl := s.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cache == nil {
		s.cache = map[string]entry{}
	}
	// Only admitted workloads reach here, so the map is as big as the set of
	// service accounts signing in; dropping stale ones keeps it there.
	for k, v := range s.cache {
		if !now.Before(v.until) {
			delete(s.cache, k)
		}
	}
	s.cache[email] = entry{groups: groups, until: now.Add(ttl)}
	return slices.Clone(groups), nil
}

// walk lists email's groups, then each group's own parents. The directory's
// userKey takes a group as well as a user, so nesting needs no other API or
// scope.
func (s *Source) walk(ctx context.Context, email string) ([]string, error) {
	base := strings.TrimRight(s.BaseURL, "/")
	if base == "" {
		base = defaultBaseURL
	}
	pagesLeft := maxPages
	return transitive(email, func(key string) ([]string, error) {
		return s.direct(ctx, base, key, &pagesLeft)
	})
}

// transitive returns start's groups, then the groups those are in, and so on.
// Each group is looked up once, so a group reached two ways, or a loop of
// groups, still ends.
func transitive(start string, parents func(string) ([]string, error)) ([]string, error) {
	found := []string{start}
	seen := map[string]bool{start: true}
	// found grows as it is walked; range would stop at its starting length.
	for i := 0; i < len(found); i++ {
		groups, err := parents(found[i])
		if err != nil {
			return nil, err
		}
		for _, group := range groups {
			if !seen[group] {
				seen[group] = true
				found = append(found, group)
			}
		}
	}
	return found[1:], nil
}

// direct lists the groups key is a direct member of, every page, spending
// pagesLeft, which the whole walk shares.
func (s *Source) direct(ctx context.Context, base, key string, pagesLeft *int) ([]string, error) {
	var out []string
	pageToken := ""
	for {
		if *pagesLeft <= 0 {
			return nil, fmt.Errorf("groups/google: more than %d pages of groups", maxPages)
		}
		*pagesLeft--
		q := url.Values{"userKey": {key}, "fields": {"nextPageToken,groups(email)"}, "maxResults": {"200"}}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		var page struct {
			Groups []struct {
				Email string `json:"email"`
			} `json:"groups"`
			NextPageToken string `json:"nextPageToken"`
		}
		if err := s.get(ctx, base+"/admin/directory/v1/groups?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		for _, g := range page.Groups {
			out = append(out, g.Email)
		}
		if pageToken = page.NextPageToken; pageToken == "" {
			return out, nil
		}
	}
}

func (s *Source) get(ctx context.Context, u string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return fmt.Errorf("groups/google: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// The body can name the member; the status is enough to act on.
		return fmt.Errorf("groups/google: directory answered %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(into); err != nil {
		return fmt.Errorf("groups/google: decode: %w", err)
	}
	return nil
}

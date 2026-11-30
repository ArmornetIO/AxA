package dex

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dexstorage "github.com/ArmornetIO/axa/internal/dex/storage"
	"github.com/ArmornetIO/axa/internal/dex/storage/memory"
)

// docServer serves body at /client.json under cacheControl, counting fetches;
// body may name the document's URL as {{id}}.
func docServer(t *testing.T, cacheControl, body string) (*httptest.Server, string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	var id string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		_, _ = w.Write([]byte(strings.ReplaceAll(body, "{{id}}", id)))
	}))
	t.Cleanup(ts.Close)
	id = ts.URL + "/client.json"
	return ts, id, &hits
}

func metadataStore(t *testing.T, docs *http.Client) mcpClients {
	s := newMCPClients(memory.New(slog.New(slog.NewTextHandler(t.Output(), nil))), knownResources{mcpResource}, nil)
	s.docs.client = docs
	return s
}

const goodDoc = `{"client_id":"{{id}}","client_name":"Editor","redirect_uris":["` + mcpRedirect + `"]}`

func TestClientMetadataDocument(t *testing.T) {
	t.Run("accepted and cached", func(t *testing.T) {
		ts, id, hits := docServer(t, "max-age=60", goodDoc)
		s := metadataStore(t, loopbackDocs(ts))
		for range 3 {
			c, err := s.GetClient(t.Context(), id)
			if err != nil {
				t.Fatalf("GetClient: %v", err)
			}
			if !c.Public || c.Secret != publicSecret || c.Name != "Editor" || len(c.RedirectURIs) != 1 {
				t.Fatalf("client = %+v", c)
			}
		}
		if n := hits.Load(); n != 1 {
			t.Errorf("fetched %d times, want 1", n)
		}
	})

	t.Run("refetched once its lifetime passes", func(t *testing.T) {
		ts, id, hits := docServer(t, "max-age=60", goodDoc)
		s := metadataStore(t, loopbackDocs(ts))
		now := time.Now()
		s.docs.now = func() time.Time { return now }
		_, _ = s.GetClient(t.Context(), id)
		now = now.Add(61 * time.Second)
		_, _ = s.GetClient(t.Context(), id)
		if n := hits.Load(); n != 2 {
			t.Errorf("fetched %d times, want 2", n)
		}
	})

	t.Run("no-store is not cached", func(t *testing.T) {
		ts, id, hits := docServer(t, "no-store", goodDoc)
		s := metadataStore(t, loopbackDocs(ts))
		_, _ = s.GetClient(t.Context(), id)
		_, _ = s.GetClient(t.Context(), id)
		if n := hits.Load(); n != 2 {
			t.Errorf("fetched %d times, want 2", n)
		}
	})

	refused := map[string]string{
		"mismatched client_id": `{"client_id":"https://other.example.com/client.json","client_name":"x","redirect_uris":["` + mcpRedirect + `"]}`,
		"oversize":             `{"client_id":"{{id}}","client_name":"` + strings.Repeat("x", metadataMaxBytes) + `","redirect_uris":["` + mcpRedirect + `"]}`,
		"no redirect_uris":     `{"client_id":"{{id}}","client_name":"x"}`,
		"no client_name":       `{"client_id":"{{id}}","redirect_uris":["` + mcpRedirect + `"]}`,
		"confidential":         `{"client_id":"{{id}}","client_name":"x","redirect_uris":["` + mcpRedirect + `"],"token_endpoint_auth_method":"private_key_jwt"}`,
		"http redirect":        `{"client_id":"{{id}}","client_name":"x","redirect_uris":["http://app.example.com/cb"]}`,
		"not json":             `client_id={{id}}`,
	}
	for name, body := range refused {
		t.Run(name, func(t *testing.T) {
			ts, id, _ := docServer(t, "", body)
			s := metadataStore(t, loopbackDocs(ts))
			if _, err := s.GetClient(t.Context(), id); !errors.Is(err, dexstorage.ErrNotFound) {
				t.Errorf("GetClient err = %v, want ErrNotFound", err)
			}
		})
	}

	t.Run("private address refused", func(t *testing.T) {
		ts, id, hits := docServer(t, "", goodDoc)
		docs := newMetadataClient(nil) // no host DialControl: public addresses only
		docs.Transport.(*http.Transport).TLSClientConfig = ts.Client().Transport.(*http.Transport).TLSClientConfig
		s := metadataStore(t, docs)
		if _, err := s.GetClient(t.Context(), id); !errors.Is(err, dexstorage.ErrNotFound) {
			t.Errorf("GetClient err = %v, want ErrNotFound", err)
		}
		if hits.Load() != 0 {
			t.Error("the document was fetched from a loopback address")
		}
	})

	t.Run("not https", func(t *testing.T) {
		s := metadataStore(t, http.DefaultClient)
		if _, err := s.GetClient(t.Context(), "http://app.example.com/client.json"); !errors.Is(err, dexstorage.ErrNotFound) {
			t.Errorf("GetClient err = %v, want ErrNotFound", err)
		}
	})
}

func TestClientMetadataCacheLifetime(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name string
		h    http.Header
		want time.Duration
	}{
		{"max-age", http.Header{"Cache-Control": {"public, max-age=600"}}, 10 * time.Minute},
		{"capped at 24h", http.Header{"Cache-Control": {"max-age=31536000"}}, metadataMaxAge},
		{"no-store wins", http.Header{"Cache-Control": {"max-age=600, no-store"}}, 0},
		{"expires", http.Header{"Expires": {now.Add(time.Hour).UTC().Format(http.TimeFormat)}}, time.Hour},
		{"none set", http.Header{}, metadataDefaultAge},
	} {
		got := cacheLifetime(tc.h, now)
		if d := got - tc.want; d < -time.Second || d > time.Second {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestMCPClientsResourcePeer(t *testing.T) {
	s := metadataStore(t, http.DefaultClient)
	ctx := withRequester(t.Context(), "https://app.example.com/client.json")
	peer, err := s.GetClient(ctx, mcpResource)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if len(peer.TrustedPeers) != 1 || peer.TrustedPeers[0] != "https://app.example.com/client.json" {
		t.Errorf("TrustedPeers = %v, want the requesting client", peer.TrustedPeers)
	}
	if s.VerifyClientSecret(peer.Secret, "") || peer.Public {
		t.Error("a resource peer must never authenticate")
	}
}

// hashingStorage stands in for the Ent store's argon2id verifier.
type hashingStorage struct{ dexstorage.Storage }

func (hashingStorage) VerifyClientSecret(stored, plaintext string) bool {
	return stored == "hash:"+plaintext
}

func TestMCPClientsVerifyClientSecret(t *testing.T) {
	mem := memory.New(slog.New(slog.NewTextHandler(t.Output(), nil)))
	s := newMCPClients(hashingStorage{mem}, knownResources{mcpResource}, nil)
	for _, tc := range []struct {
		stored, plaintext string
		want              bool
	}{
		{"hash:right", "right", true},
		{"hash:right", "wrong", false},
		{"hash:right", "", false},
		{publicSecret, "", true},
		{publicSecret, "anything", false},
		{peerSecret, "", false},
	} {
		if got := s.VerifyClientSecret(tc.stored, tc.plaintext); got != tc.want {
			t.Errorf("VerifyClientSecret(%q, %q) = %v, want %v", tc.stored, tc.plaintext, got, tc.want)
		}
	}

	// Only a registered public client gets the empty-secret stand-in; a
	// stored client keeps the secret it must present.
	ctx := t.Context()
	for _, c := range []dexstorage.Client{
		{ID: registeredClientPrefix + "a", Secret: "hash:s", Public: true, Name: "a"},
		{ID: "public-app", Secret: "hash:s", Public: true, Name: "b"},
		{ID: registeredClientPrefix + "confidential", Secret: "hash:s", Name: "c"},
	} {
		if err := mem.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetClient(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if want := c.Public && strings.HasPrefix(c.ID, registeredClientPrefix); (got.Secret == publicSecret) != want {
			t.Errorf("%s: secret stand-in = %v, want %v", c.ID, got.Secret == publicSecret, want)
		}
	}
}

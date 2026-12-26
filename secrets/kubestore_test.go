package secrets

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// fakeSecrets serves the Secrets of namespace "secrets" and nothing else, the
// way RBAC scoped to that namespace does.
func fakeSecrets(t *testing.T, objs map[string]map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+relayToken {
			t.Errorf("Authorization = %q, want the relay's own token", got)
		}
		const prefix = "/api/v1/namespaces/secrets/secrets/"
		if r.Method != http.MethodGet || len(r.URL.Path) <= len(prefix) || r.URL.Path[:len(prefix)] != prefix {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		data, ok := objs[r.URL.Path[len(prefix):]]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Secret", "data": data})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newKubeStore(t *testing.T, srv *httptest.Server) Store {
	t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	s, err := NewKubeStore(KubeStoreConfig{
		Server:    srv.URL,
		TokenPath: writeFile(t, "token", []byte(relayToken+"\n")),
		CAPath:    writeFile(t, "ca.crt", ca),
		Namespace: "secrets",
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKubeStore(t *testing.T) {
	s := newKubeStore(t, fakeSecrets(t, map[string]map[string][]byte{
		"stripe": {"apiKey": []byte("sk_live_\x00binary")},
	}))
	ctx := context.Background()

	got, err := s.Read(ctx, "stripe/apiKey")
	if err != nil || string(got) != "sk_live_\x00binary" {
		t.Fatalf("Read = %q, %v; want the value unchanged", got, err)
	}
	for _, loc := range []string{"stripe/other", "missing/apiKey", "../kube-system/x", "stripe", "Stripe/apiKey"} {
		_, err := s.Read(ctx, loc)
		if !errors.Is(err, ErrKubeNotReadable) {
			t.Errorf("Read(%q) err = %v, want ErrKubeNotReadable", loc, err)
		}
		if errors.Is(err, ErrUnavailable) {
			t.Errorf("Read(%q) is retryable; a missing secret is permanent", loc)
		}
	}
}

func TestKubeStoreAPIDownIsRetryable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "etcd timeout", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	if _, err := newKubeStore(t, srv).Read(context.Background(), "stripe/apiKey"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("err = %v, want ErrUnavailable", err)
	}
}

func TestKubeStoreList(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	changed := created.Add(48 * time.Hour)
	pages := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != partialMetadata {
			t.Errorf("Accept = %q: a list must ask for metadata only, or every value comes back", got)
		}
		if r.URL.Path != "/api/v1/namespaces/secrets/secrets" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		pages++
		item := func(name string) map[string]any {
			return map[string]any{"metadata": map[string]any{
				"name":              name,
				"labels":            map[string]string{"team": "payments"},
				"annotations":       map[string]string{"armornet-vendor": "stripe", "note": "free text"},
				"creationTimestamp": created,
				"managedFields":     []map[string]any{{"time": changed}},
			}}
		}
		if r.URL.Query().Get("continue") == "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{"continue": "p2"}, "items": []any{item("stripe-live")}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{}, "items": []any{item("slack-bot")}})
	}))
	t.Cleanup(srv.Close)

	got, err := newKubeStore(t, srv).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if pages != 2 || len(got) != 2 || got[0].Location != "stripe-live" || got[1].Location != "slack-bot" {
		t.Fatalf("List = %+v over %d pages; want both secrets across the continue token", got, pages)
	}
	e := got[0]
	if !e.Created.Equal(created) || !e.Changed.Equal(changed) {
		t.Errorf("times = %v, %v; want created and the newest managed-fields time", e.Created, e.Changed)
	}
	if e.Tags["team"] != "payments" || e.Tags["armornet-vendor"] != "stripe" || e.Tags["note"] != "" {
		t.Errorf("tags = %v; want labels and armornet- annotations only", e.Tags)
	}
}

func TestKubeStoreListDenied(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	if _, err := newKubeStore(t, srv).List(context.Background()); !errors.Is(err, ErrListDenied) {
		t.Fatalf("err = %v, want ErrListDenied", err)
	}
}

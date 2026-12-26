package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa/secrets"
)

const value = "s3cret-value"

// mapStore stands in for gcp.Store, so the test needs no cloud.
type mapStore map[string]string

func (m mapStore) Read(_ context.Context, loc string) ([]byte, error) {
	v, ok := m[loc]
	if !ok {
		return nil, secrets.ErrRefused
	}
	return []byte(v), nil
}
func (m mapStore) List(context.Context) ([]secrets.Entry, error) { return nil, nil }

func newTestServer(t *testing.T, log *bytes.Buffer) *httptest.Server {
	t.Helper()
	b, err := secrets.New(secrets.Config{
		Stores:   map[string]secrets.Store{"gcp": mapStore{"projects/p/secrets/db/versions/1": value}},
		Mappings: map[string]secrets.Mapping{"db-password": {Store: "gcp", Location: "projects/p/secrets/db/versions/1"}},
		Grants:   secrets.NewGrantTable(secrets.Grant{Subject: "ns/default/sa/app", Secret: "db-password"}),
		Recorder: logRecorder{slog.New(slog.NewJSONHandler(log, nil))},
	})
	if err != nil {
		t.Fatal(err)
	}
	v := tokens{
		"app-token":   {Kind: secrets.Workload, Subject: "ns/default/sa/app"},
		"other-token": {Kind: secrets.Workload, Subject: "ns/default/sa/other"},
	}
	srv := httptest.NewServer(newHandler(b, v))
	t.Cleanup(srv.Close)
	return srv
}

type tokens map[string]secrets.Caller

func (m tokens) Verify(_ context.Context, token string) (secrets.Caller, error) {
	c, ok := m[token]
	if !ok {
		return secrets.Caller{}, io.EOF
	}
	return c, nil
}

func get(t *testing.T, srv *httptest.Server, name, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/secrets/"+name, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestOnlyTheGrantedCallerReadsTheValue(t *testing.T) {
	var log bytes.Buffer
	srv := newTestServer(t, &log)

	if code, body := get(t, srv, "db-password", "app-token"); code != http.StatusOK || body != value {
		t.Fatalf("granted caller: %d %q", code, body)
	}
	if code, _ := get(t, srv, "db-password", "other-token"); code != http.StatusForbidden {
		t.Errorf("ungranted caller: got %d, want 403", code)
	}
	if code, _ := get(t, srv, "db-password", "forged"); code != http.StatusUnauthorized {
		t.Errorf("unknown token: got %d, want 401", code)
	}
	if code, _ := get(t, srv, "db-password", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: got %d, want 401", code)
	}
	if code, _ := get(t, srv, "Not_A_Name", "app-token"); code != http.StatusBadRequest {
		t.Errorf("malformed name: got %d, want 400", code)
	}
	if strings.Contains(log.String(), value) {
		t.Errorf("access record holds the value:\n%s", log.String())
	}
}

func TestMissingSecretLooksLikeNoGrant(t *testing.T) {
	srv := newTestServer(t, &bytes.Buffer{})
	noGrantCode, noGrant := get(t, srv, "db-password", "other-token")
	missingCode, missing := get(t, srv, "no-such-secret", "app-token")
	if noGrantCode != missingCode || noGrant != missing {
		t.Errorf("a caller can tell a missing secret (%d %q) from a missing grant (%d %q)", missingCode, missing, noGrantCode, noGrant)
	}
}

func TestEveryAccessIsRecorded(t *testing.T) {
	var log bytes.Buffer
	srv := newTestServer(t, &log)
	get(t, srv, "db-password", "app-token")
	get(t, srv, "db-password", "other-token")
	get(t, srv, "db-password", "forged")
	for _, want := range []string{`"outcome":"requested"`, `"outcome":"served"`, `"reason":"no_grant"`, `"reason":"bad_credential"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("no record with %s in:\n%s", want, log.String())
		}
	}
}

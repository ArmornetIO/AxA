package auth0

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestScopes(t *testing.T) {
	tokens, status := 0, http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/token":
			tokens++
			if r.FormValue("client_secret") != "s3cret" || r.FormValue("audience") != "https://acme.auth0.com/api/v2/" {
				http.Error(w, "bad", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "mgmt", "expires_in": 86400})
		case "/api/v2/client-grants":
			if r.Header.Get("Authorization") != "Bearer mgmt" || r.URL.Query().Get("client_id") != "abc123" || status != http.StatusOK {
				http.Error(w, "no", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"client_id": "abc123", "audience": "reports", "scope": []string{"read:q3"}},
				// Neither is this application's grant on this API.
				{"client_id": "abc123", "audience": "billing", "scope": []string{"write:invoices"}},
				{"client_id": "other", "audience": "reports", "scope": []string{"read:q4"}},
			})
		}
	}))
	defer srv.Close()
	src := &Source{
		Domain: "acme.auth0.com", ClientID: "mgmt-app", Audience: "reports", BaseURL: srv.URL, Client: srv.Client(),
		Secret: func(context.Context) (string, error) { return "s3cret", nil },
	}

	for range 2 {
		got, err := src.Scopes(context.Background(), "abc123@clients")
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"read:q3"}; !slices.Equal(got, want) {
			t.Errorf("scopes = %v, want %v", got, want)
		}
	}
	if tokens != 1 {
		t.Errorf("fetched %d management tokens for two lookups, want 1", tokens)
	}

	// A person's subject must never be looked up as an application.
	if _, err := src.Scopes(context.Background(), "auth0|6412"); err == nil {
		t.Error("a user subject was looked up")
	}
	// A refusal is an error, never "no scopes".
	status = http.StatusForbidden
	if _, err := src.Scopes(context.Background(), "abc123@clients"); err == nil {
		t.Error("a 403 from Auth0 read as no scopes")
	}
}

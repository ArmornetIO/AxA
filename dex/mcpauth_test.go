package dex

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"testing"

	dexserver "github.com/ArmornetIO/axa/internal/dex/server"
	"github.com/ArmornetIO/axa/internal/dex/server/signer"
	dexstorage "github.com/ArmornetIO/axa/internal/dex/storage"
	"github.com/ArmornetIO/axa/internal/dex/storage/memory"
)

const (
	mcpIssuer   = "https://id.example.com/dex"
	mcpResource = "https://api.example.com/mcp/org-1"
	mcpRedirect = "http://127.0.0.1:3000/callback"
	mcpVerifier = "a-pkce-verifier-of-forty-three-or-more-characters"
)

type knownResources []string

func (k knownResources) Known(_ context.Context, uri string) bool { return slices.Contains(k, uri) }

type mcpHarness struct {
	h    http.Handler
	stor mcpClients
}

// newMCPHarness is the broker over memory storage with one mock connector that
// signs anyone in; docs, when set, fetches client metadata documents.
func newMCPHarness(t *testing.T, docs *http.Client) mcpHarness {
	t.Helper()
	ctx := t.Context()
	logger := slog.New(slog.NewTextHandler(t.Output(), nil))
	resources := knownResources{mcpResource}
	srv, err := New(Config{IssuerURL: mcpIssuer, MCP: MCPConfig{Resources: resources, DynamicRegistration: true}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	mem := memory.New(logger)
	if err := mem.CreateConnector(ctx, dexstorage.Connector{ID: "mock", Type: "mockCallback", Name: "Mock", ResourceVersion: "1"}); err != nil {
		t.Fatalf("create connector: %v", err)
	}
	stor := newMCPClients(mem, resources, nil)
	if docs != nil {
		stor.docs.client = docs
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sig, err := signer.NewMockSigner(key)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	policy, err := dexserver.NewRefreshTokenPolicy(logger, false, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	dexSrv, err := dexserver.NewServer(ctx, dexserver.Config{
		Issuer:                     mcpIssuer,
		RefreshTokenPolicy:         policy,
		Storage:                    stor,
		Logger:                     logger,
		Signer:                     sig,
		SkipApprovalScreen:         true,
		EnableClientCredentials:    true,
		AllowNoConnectors:          true,
		ContinueOnConnectorFailure: true,
	})
	if err != nil {
		t.Fatalf("dex server init: %v", err)
	}
	srv.b.initialise(dexSrv, stor, newSecretResolver(), sig)
	return mcpHarness{h: srv.b.Handler(), stor: stor}
}

func (x mcpHarness) get(target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	x.h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w
}

func (x mcpHarness) post(target, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	x.h.ServeHTTP(w, r)
	return w
}

func (x mcpHarness) token(form url.Values) *httptest.ResponseRecorder {
	return x.post("/dex/token", "application/x-www-form-urlencoded", form.Encode())
}

func (x mcpHarness) register(t *testing.T) string {
	t.Helper()
	w := x.post("/dex/register", "application/json", `{"client_name":"Editor","redirect_uris":["`+mcpRedirect+`"]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp["client_id"].(string)
}

func challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func authQuery(clientID string) url.Values {
	return url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {mcpRedirect},
		"response_type":         {"code"},
		"scope":                 {"offline_access"},
		"state":                 {"st"},
		"code_challenge":        {challenge(mcpVerifier)},
		"code_challenge_method": {"S256"},
		"resource":              {mcpResource},
	}
}

// signIn runs the browser leg to the client's redirect and returns where it lands.
func (x mcpHarness) signIn(t *testing.T, q url.Values) *url.URL {
	t.Helper()
	w := x.get("/dex/auth/mock?" + q.Encode())
	if w.Code != http.StatusFound {
		t.Fatalf("auth: %d %s", w.Code, w.Body)
	}
	cb, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	w = x.get(cb.RequestURI())
	if w.Code != http.StatusSeeOther {
		t.Fatalf("callback: %d %s", w.Code, w.Body)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func tokenClaims(t *testing.T, body []byte) (map[string]any, string) {
	t.Helper()
	var resp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(resp.AccessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("access token is not a JWT: %q", resp.AccessToken)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims, resp.RefreshToken
}

func audience(claims map[string]any) []string {
	switch a := claims["aud"].(type) {
	case string:
		return []string{a}
	case []any:
		var out []string
		for _, v := range a {
			out = append(out, v.(string))
		}
		return out
	}
	return nil
}

func oauthError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	return e.Error
}

func TestMCPDiscoveryMetadata(t *testing.T) {
	x := newMCPHarness(t, nil)
	for _, path := range []string{"/dex/.well-known/openid-configuration", "/.well-known/oauth-authorization-server/dex"} {
		t.Run(path, func(t *testing.T) {
			w := x.get(path)
			if w.Code != http.StatusOK {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			var doc map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"issuer":                                         mcpIssuer,
				"registration_endpoint":                          mcpIssuer + "/register",
				"client_id_metadata_document_supported":          true,
				"authorization_response_iss_parameter_supported": true,
			}
			for k, v := range want {
				if doc[k] != v {
					t.Errorf("%s = %v, want %v", k, doc[k], v)
				}
			}
			if m := doc["code_challenge_methods_supported"].([]any); len(m) != 1 || m[0] != "S256" {
				t.Errorf("code_challenge_methods_supported = %v, want [S256]", m)
			}
			if m := doc["token_endpoint_auth_methods_supported"].([]any); !slices.Contains(m, any("none")) {
				t.Errorf("token_endpoint_auth_methods_supported = %v, want none listed", m)
			}
		})
	}
}

func TestMCPRegistration(t *testing.T) {
	x := newMCPHarness(t, nil)
	w := x.post("/dex/register", "application/json", `{"client_name":"Editor","redirect_uris":["`+mcpRedirect+`","https://app.example.com/cb"]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", w.Code, w.Body)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	id, _ := resp["client_id"].(string)
	if !strings.HasPrefix(id, registeredClientPrefix) || resp["token_endpoint_auth_method"] != "none" || resp["client_secret"] != nil {
		t.Fatalf("response = %v, want a public client with no secret", resp)
	}
	c, err := x.stor.GetClient(t.Context(), id)
	if err != nil || !c.Public || len(c.RedirectURIs) != 2 || c.Name != "Editor" {
		t.Fatalf("stored = %+v, %v", c, err)
	}

	for name, tc := range map[string]struct{ body, want string }{
		"no redirect":         {`{"client_name":"x"}`, "invalid_redirect_uri"},
		"http off loopback":   {`{"redirect_uris":["http://app.example.com/cb"]}`, "invalid_redirect_uri"},
		"custom scheme":       {`{"redirect_uris":["javascript:alert(1)"]}`, "invalid_redirect_uri"},
		"confidential client": {`{"redirect_uris":["` + mcpRedirect + `"],"token_endpoint_auth_method":"client_secret_basic"}`, "invalid_client_metadata"},
		"client credentials":  {`{"redirect_uris":["` + mcpRedirect + `"],"grant_types":["client_credentials"]}`, "invalid_client_metadata"},
		"not json":            {`redirect_uris=x`, "invalid_client_metadata"},
	} {
		t.Run(name, func(t *testing.T) {
			w := x.post("/dex/register", "application/json", tc.body)
			if w.Code != http.StatusBadRequest || oauthError(t, w) != tc.want {
				t.Errorf("%d %s, want 400 %s", w.Code, w.Body, tc.want)
			}
		})
	}
}

// metadataServer serves a client ID metadata document naming its own URL.
func metadataServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	var id string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":"` + id + `","client_name":"Editor","redirect_uris":["` + mcpRedirect + `"],"token_endpoint_auth_method":"none"}`))
	}))
	t.Cleanup(ts.Close)
	id = ts.URL + "/client.json"
	return ts, id
}

// loopbackDocs is the production metadata client, allowed to dial the test
// server and trusting its certificate.
func loopbackDocs(ts *httptest.Server) *http.Client {
	c := newMetadataClient(func(string, string, syscall.RawConn) error { return nil })
	c.Transport.(*http.Transport).TLSClientConfig = ts.Client().Transport.(*http.Transport).TLSClientConfig
	return c
}

func TestMCPAudienceIsResource(t *testing.T) {
	ts, docID := metadataServer(t)
	x := newMCPHarness(t, loopbackDocs(ts))
	for name, clientID := range map[string]string{
		"registered":        x.register(t),
		"metadata document": docID,
	} {
		t.Run(name, func(t *testing.T) {
			loc := x.signIn(t, authQuery(clientID))
			q := loc.Query()
			if got := q.Get("iss"); got != mcpIssuer {
				t.Errorf("iss = %q, want %q", got, mcpIssuer)
			}
			if q.Get("code") == "" || q.Get("state") != "st" {
				t.Fatalf("redirect = %s, want code and state", loc)
			}

			w := x.token(url.Values{
				"grant_type":    {grantAuthorizationCode},
				"code":          {q.Get("code")},
				"redirect_uri":  {mcpRedirect},
				"client_id":     {clientID},
				"code_verifier": {mcpVerifier},
				"resource":      {mcpResource},
			})
			if w.Code != http.StatusOK {
				t.Fatalf("token: %d %s", w.Code, w.Body)
			}
			claims, refresh := tokenClaims(t, w.Body.Bytes())
			if aud := audience(claims); !slices.Contains(aud, mcpResource) {
				t.Errorf("aud = %v, want it to hold %s", aud, mcpResource)
			}
			if claims["azp"] != clientID {
				t.Errorf("azp = %v, want %s", claims["azp"], clientID)
			}

			// A public client refreshes with no secret, for the same resource.
			w = x.token(url.Values{
				"grant_type":    {grantRefreshToken},
				"refresh_token": {refresh},
				"client_id":     {clientID},
				"resource":      {mcpResource},
			})
			if w.Code != http.StatusOK {
				t.Fatalf("refresh: %d %s", w.Code, w.Body)
			}
			if claims, _ := tokenClaims(t, w.Body.Bytes()); !slices.Contains(audience(claims), mcpResource) {
				t.Errorf("refreshed aud = %v, want it to hold %s", audience(claims), mcpResource)
			}
		})
	}
}

func TestMCPUnknownResourceRefused(t *testing.T) {
	x := newMCPHarness(t, nil)
	id := x.register(t)
	q := authQuery(id)
	q.Set("resource", "https://elsewhere.example.com/mcp")
	if w := x.get("/dex/auth/mock?" + q.Encode()); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_target") {
		t.Errorf("auth: %d %s, want 400 invalid_target", w.Code, w.Body)
	}
	q.Add("resource", mcpResource)
	if w := x.get("/dex/auth?" + q.Encode()); w.Code != http.StatusBadRequest {
		t.Errorf("auth with two resources: %d, want 400", w.Code)
	}
	w := x.token(url.Values{"grant_type": {grantRefreshToken}, "refresh_token": {"x"}, "client_id": {id}, "resource": {"https://elsewhere.example.com/mcp"}})
	if w.Code != http.StatusBadRequest || oauthError(t, w) != "invalid_target" {
		t.Errorf("token: %d %s, want 400 invalid_target", w.Code, w.Body)
	}
}

func TestMCPPlainPKCERefused(t *testing.T) {
	x := newMCPHarness(t, nil)
	id := x.register(t)
	for name, edit := range map[string]func(url.Values){
		"plain":               func(q url.Values) { q.Set("code_challenge_method", "plain") },
		"missing":             func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") },
		"no method, so plain": func(q url.Values) { q.Del("code_challenge_method") },
	} {
		t.Run(name, func(t *testing.T) {
			q := authQuery(id)
			edit(q)
			if w := x.get("/dex/auth/mock?" + q.Encode()); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "S256") {
				t.Errorf("%d %s, want 400 naming S256", w.Code, w.Body)
			}
		})
	}
}

func TestMCPClientOtherGrantsRefused(t *testing.T) {
	x := newMCPHarness(t, nil)
	id := x.register(t)
	w := x.token(url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "scope": {"openid"}})
	if w.Code != http.StatusBadRequest || oauthError(t, w) != "unauthorized_client" {
		t.Errorf("client_credentials: %d %s, want 400 unauthorized_client", w.Code, w.Body)
	}
}

func TestMCPErrorRedirectCarriesIss(t *testing.T) {
	x := newMCPHarness(t, nil)
	q := authQuery(x.register(t))
	q.Set("scope", "openid no-such-scope")
	w := x.get("/dex/auth/mock?" + q.Encode())
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || loc.Query().Get("error") == "" || loc.Query().Get("iss") != mcpIssuer {
		t.Errorf("%d Location %q, want an error redirect carrying iss", w.Code, w.Header().Get("Location"))
	}
}

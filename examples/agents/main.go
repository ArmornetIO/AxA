// agents puts one API behind AxA agent tokens. Three agents, built with three
// different SDKs, each get their own OAuth client, so the API can tell them
// apart. It also answers Envoy's ext_authz for a second API that has no AxA
// code in it: what each agent may read there is decided by mappings.yaml and
// routes.yaml, from the groups the agent has in its org's identity provider.
package main

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strings"
	"time"

	_ "github.com/lib/pq"
	"golang.org/x/oauth2/google"
	"gopkg.in/yaml.v3"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/access"
	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/authz"
	"github.com/ArmornetIO/axa/clients"
	"github.com/ArmornetIO/axa/dex"
	"github.com/ArmornetIO/axa/fga"
	"github.com/ArmornetIO/axa/groups/auth0"
	googlegroups "github.com/ArmornetIO/axa/groups/google"
	"github.com/ArmornetIO/axa/pgstore"
	"github.com/ArmornetIO/axa/service"
	"github.com/ArmornetIO/axa/web"
)

const (
	orgID = "demo-org"
	// idpConnector is the org's identity provider as the issuer knows it, and
	// idpAudience what a token from it must be addressed to.
	idpConnector = "idp"
	idpAudience  = "axa-agents"
)

// An agent's client id is agent:<org>:<agent>, and the token's subject is its
// client id. A real deployment uses a fresh uuid per agent; names read better
// in a demo log.
var agents = []string{"claude", "copilot", "langchain"}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, stop); err != nil {
		slog.Error("agents", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, stop context.CancelFunc) error {
	dsn := env("DATABASE_URL", "postgres://postgres:axa@localhost:5434/axa?sslmode=disable")
	base := env("BASE_URL", "http://localhost:8082")
	issuer := base + "/dex"
	idp, err := newIDP(ctx)
	if err != nil {
		return err
	}

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	// AxA never migrates; the host applies the DDL. It is idempotent.
	for _, ddl := range []string{dex.Schema(), fga.Schema(), pgstore.Schema()} {
		if _, err := db.ExecContext(ctx, ddl); err != nil {
			return err
		}
	}

	model, err := os.ReadFile("model.fga")
	if err != nil {
		return err
	}
	mapper, err := authz.LoadMapper("mappings.yaml")
	if err != nil {
		return err
	}
	routesFile, err := os.ReadFile("routes.yaml")
	if err != nil {
		return err
	}
	routes, err := access.ParseExtAuthzRoutes(routesFile)
	if err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO organizations (id, name, slug) VALUES ($1, 'Demo', 'demo') ON CONFLICT DO NOTHING`, orgID); err != nil {
		return err
	}
	registry := pgstore.NewClientRegistry(db)

	svc, err := service.New(ctx, service.Config{
		Dex: dex.Config{
			IssuerURL:   issuer,
			DatabaseURL: dsn,
			Seeders:     []axa.StartupSeeder{seed{issuer: idp.issuer, registry: registry}},
			// Short-lived on purpose: a leaked token is worth 15 minutes.
			IDTokensValidFor: 15 * time.Minute,
			RotateKeysAfter:  10 * time.Minute,
			Workload:         idp.admit,
			WorkloadGroups:   idp.carry,
			WorkloadTokenTTL: 15 * time.Minute,
		},
		FGA:    fga.Config{DatastoreURI: dsn, ModelData: model, StoreName: "agents-example"},
		Mapper: mapper,
		Health: service.HealthConfig{Disabled: true},
	})
	if err != nil {
		return err
	}
	go func() {
		if err := svc.Start(ctx); err != nil {
			slog.Error("axa service stopped", "err", err)
			stop()
		}
	}()

	// Checks the token's signature in process against the issuer's own keys.
	guard := authn.NewAgentTokenProviderFromVerifier(svc.NewVerifier(ctx, issuer))

	// What Envoy asks before a request reaches the reports API. The groups a
	// check maps to relations are the ones in the caller's token.
	graph := access.CheckerGraph(svc.Checker(), func(ctx context.Context) []string {
		if claims, ok := authn.FromContext(ctx); ok {
			return claims.Groups()
		}
		return nil
	})
	extAuthz, err := access.ExtAuthz(guard, &access.Pipeline{
		Evaluators: access.StandardEvaluators(nil, nil, nil, nil, graph),
		Sink:       logSink{},
	}, routes)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/dex/", svc.Broker().Handler())
	mux.Handle("/authz/", http.StripPrefix("/authz", extAuthz))
	mux.HandleFunc("GET /api/whoami", func(w http.ResponseWriter, r *http.Request) {
		claims, err := guard.Authenticate(r.Context(), r)
		if err != nil {
			http.Error(w, `{"error":"agent token required"}`, http.StatusUnauthorized)
			return
		}
		agent := claims.(authn.AgentPrincipal)
		slog.Info("whoami", "subject", claims.Subject())
		_ = json.NewEncoder(w).Encode(whoami{Subject: claims.Subject(), Org: agent.OrgID(), Agent: agent.AgentID()})
	})

	// The admin routes manage agent clients; `identity client list` and the
	// other commands in cli/cmd/identity call them. Who the caller is belongs to
	// the host: this demo has one operator token, where a real host puts its
	// sign-in and policy. With no ADMIN_TOKEN the routes are not mounted.
	if token := os.Getenv("ADMIN_TOKEN"); token != "" {
		// Every store here is AxA's own, on the one database: a route whose
		// store is left nil answers 503 instead of being absent.
		admin := &web.Admin{
			Clients:         &clients.Minter{Clients: clients.FromBroker(svc.Broker()), Registry: registry},
			Workloads:       pgstore.NewWorkloadStore(db),
			PATs:            pgstore.NewPATStore(db),
			Orgs:            pgstore.NewOrgStore(db),
			Invites:         pgstore.NewInviteStore(db),
			Users:           pgstore.NewUserStore(db),
			Members:         pgstore.NewUserStore(db),
			DomainAllowlist: pgstore.NewDomainAllowlistStore(db),
			Connectors:      svc.Broker().Connectors(),
			IssuerURL:       issuer,
			// The scopes a token may carry are the host's product, not AxA's.
			Scopes: authn.ScopeCatalog{"agents:read", "agents:write"},
		}
		operator := web.Caller{OrgID: orgID, Role: authn.RoleAdmin}
		for _, rt := range admin.Routes() {
			mux.Handle(rt.Method+" "+rt.Path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
					http.Error(w, `{"error":"operator token required"}`, http.StatusUnauthorized)
					return
				}
				rt.Handler.ServeHTTP(w, r.WithContext(web.WithCaller(r.Context(), operator)))
			}))
		}
	}

	u, err := url.Parse(base)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: ":" + u.Port(), Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	// #nosec G118 -- shutdown watcher; Background is the only correct parent once ctx is done
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
		_ = svc.Stop(shutdown)
	}()
	slog.Info("listening", "url", base)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type whoami struct {
	Subject string `json:"subject"`
	Org     string `json:"org"`
	Agent   string `json:"agent"`
}

// seed registers one confidential client per agent and writes their secrets
// to agents.env. A secret is shown once (AxA stores only its hash), so every
// start rotates them; a real host hands each secret to its agent's secret store.
type seed struct {
	issuer   string
	registry *pgstore.ClientRegistry
}

func (seed) Name() string { return "agents" }

func (s seed) Seed(ctx context.Context, b axa.Broker) error {
	// The issuer uses this connector only to find the IdP's keys: an agent
	// never signs in through a browser, so the client here is never used.
	// #nosec G117 -- the client secret is the placeholder "unused"; no browser sign-in reads it
	cfg, err := json.Marshal(oidcConnector{Issuer: s.issuer, ClientID: "unused", ClientSecret: "unused", RedirectURI: "http://localhost/unused"})
	if err != nil {
		return err
	}
	conn := axa.Connector{
		ID:     idpConnector,
		Name:   "The org's identity provider",
		Config: axa.OpaqueConnectorConfig{Type: "oidc", RawConfig: cfg},
	}
	// IDP may have changed since the connector was made.
	if err = b.Connectors().Create(ctx, conn); errors.Is(err, axa.ErrConnectorExists) {
		err = b.Connectors().Update(ctx, conn)
	}
	if err != nil {
		return err
	}
	var out strings.Builder
	for _, name := range agents {
		id := "agent:" + orgID + ":" + name
		if _, err := b.Clients().Create(ctx, axa.Client{ID: id, Name: name}); err != nil && !errors.Is(err, axa.ErrClientExists) {
			return err
		}
		// The registry row is what lets the admin routes manage the client.
		if err := s.registry.Record(ctx, id, orgID, ""); err != nil {
			return err
		}
		secret, err := b.Clients().RotateSecret(ctx, id)
		if err != nil {
			return err
		}
		fmt.Fprintf(&out, "%s_SECRET=%s\n", strings.ToUpper(name), secret)
	}
	return os.WriteFile("agents.env", []byte(out.String()), 0o600)
}

// idp is the org's identity provider as this host uses it: where its keys
// are, which of its identities is which agent, and where an agent's groups
// come from. Only the last differs between providers.
type idp struct {
	issuer string
	// bindings is the IdP token's sub -> the agent it may sign in as.
	bindings map[string]string
	groups   func(ctx context.Context, a dex.WorkloadAttempt) ([]string, error)
}

func newIDP(ctx context.Context) (*idp, error) {
	data, err := os.ReadFile("bindings.yaml")
	if err != nil {
		return nil, err
	}
	var cfg struct {
		Bindings map[string]string `yaml:"bindings"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	p := &idp{bindings: cfg.Bindings}
	switch name := env("IDP", "keycloak"); name {
	case "keycloak":
		// Keycloak puts group membership in the token (a mapper on the client).
		p.issuer = env("IDP_ISSUER", "http://localhost:8084/realms/axa")
		p.groups = func(_ context.Context, a dex.WorkloadAttempt) ([]string, error) { return a.Groups, nil }
	case "auth0":
		// Auth0 has no groups for applications; what an application is
		// granted on the API is read from the Management API.
		domain := os.Getenv("AUTH0_DOMAIN")
		p.issuer = "https://" + domain + "/"
		src := &auth0.Source{
			Domain: domain, ClientID: os.Getenv("AUTH0_MGMT_CLIENT_ID"), Audience: idpAudience,
			Secret: func(context.Context) (string, error) { return os.Getenv("AUTH0_MGMT_CLIENT_SECRET"), nil },
		}
		p.groups = func(ctx context.Context, a dex.WorkloadAttempt) ([]string, error) { return src.Scopes(ctx, a.Subject) }
	case "google":
		// A Google token carries no groups; the directory is asked which
		// Google Groups the service account is in. Application default
		// credentials: on Google Cloud there is no key to hold.
		p.issuer = "https://accounts.google.com"
		client, err := google.DefaultClient(ctx, googlegroups.Scope)
		if err != nil {
			return nil, err
		}
		src := &googlegroups.Source{Client: client}
		p.groups = func(ctx context.Context, a dex.WorkloadAttempt) ([]string, error) { return src.Groups(ctx, a.Email) }
	default:
		return nil, fmt.Errorf("IDP=%q: want keycloak, auth0 or google", name)
	}
	return p, nil
}

// admit decides whether an IdP token signs in as the agent client it names:
// bindings.yaml must give that IdP identity that agent, in this org.
func (p *idp) admit(_ context.Context, a dex.WorkloadAttempt) (time.Duration, error) {
	if a.Err != nil {
		return 0, a.Err
	}
	org, agent, ok := authn.ParseAgentClientID(a.ClientID)
	if !ok || org != orgID || a.ConnectorID != idpConnector || p.bindings[a.Subject] != agent || !slices.Contains(a.Audience, idpAudience) {
		return 0, errors.New("no binding for this workload")
	}
	return 0, nil
}

// carry picks the groups that go into the agent's token. The prefix is what
// keeps an org's own names apart from any group the host makes up itself:
// mappings.yaml can only grant on "idp:" groups.
func (p *idp) carry(ctx context.Context, a dex.WorkloadAttempt) ([]string, error) {
	groups, err := p.groups(ctx, a)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(groups))
	for i, g := range groups {
		out[i] = "idp:" + g
	}
	return out, nil
}

// logSink prints each ext_authz decision; a real host stores them.
type logSink struct{}

func (logSink) Emit(d access.Decision) {
	subject := "nobody"
	if d.Subject != nil {
		subject = string(d.Subject.Kind) + ":" + d.Subject.ID
	}
	slog.Info("authz", "subject", subject, "route", d.Action.Method+" "+d.Action.Pattern,
		"object", d.Resource.Type+":"+d.Resource.ID, "outcome", d.Outcome, "reason", d.Reason)
}

func (logSink) Dropped() uint64 { return 0 }

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// oidcConnector is the config of the OIDC connector the issuer reads the
// IdP's keys through.
type oidcConnector struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"clientID"`
	ClientSecret string `json:"clientSecret"` // #nosec G117 -- always "unused": agents never sign in through a browser
	RedirectURI  string `json:"redirectURI"`
}

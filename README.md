# AxA

**Agent x Anything Authentication: one Go library that signs in people, agents and outsiders, and decides what each may touch.**

The caller on the other end of an API request is no longer just a person. AxA
authenticates everything in one chain and authorizes it all in one place:

- **People** sign in through the IdP they already use: an embedded Dex brokers
  OIDC, SAML and LDAP, with TOTP and WebAuthn as a second factor.
- **Agents** carry credentials the service issues itself: personal access
  tokens, agent tokens and the OAuth `client_credentials` grant.
- **Outsiders**, like a vendor filling in a single form, get a single-use magic
  link scoped to one object, never an account.
- **Everyone** ends up as the same `Claims`, and a single OpenFGA relationship
  check decides their access.

<img src="docs/scenes/axa-broker.gif" width="100%" alt="AxA brokers identity: people sign in through their own organisation's identity provider (OIDC, SAML or LDAP), agents with their own credential or a token from their IdP, and an outsider with a single-use link. Each becomes one subject, OpenFGA decides what it may touch, and the service that asked enforces it. The decision log shows the latest verdicts; the outsider is denied an object its link was not scoped to">

AxA is built to be embedded. Your application imports `github.com/ArmornetIO/axa`;
it never imports yours.

## One request, every layer

Zoom in on a single request and AxA is a fixed sequence of checks. Each one
answers a single question, and the first one that refuses ends the request:

<img src="docs/scenes/axa-request.gif" width="100%" alt="One request through AxA, layer by layer: the authn chain names the caller, the route's declared rule is looked up, then the credential's scope ceiling, terms consent, the plan's tier and quota, and last an OpenFGA relationship check. The first layer that refuses ends the request with a coded 403, the layers after it are recorded as not run, and the handler runs only when every layer permits. Four requests loop: one allowed, one stopped by its key's scope, one stopped by OpenFGA because the caller has no relation to that vendor, and one stopped because the route declares no rule.">

1. **Authn.** The authenticator chain turns the credential (session, personal
   access token, agent token, magic link) into one principal. A credential that
   a provider recognises and rejects ends the chain; it never falls back to a
   weaker provider.
2. **Policy.** [`ginauthz`](ginauthz) looks up the rule declared for the
   route's method and pattern, such as `editor` on `vendor:<:id>` with scope
   `vendors:write`. A route with no declared rule is denied
   (`no_policy_for_route`), and the zero value of a rule is a deny.
3. **Identity.** The credential's ceiling. A restricted key stays restricted
   even when its owner could do more.
4. **Consent.** The caller has accepted the current terms.
5. **Commercial.** The org's tier includes this route and its quota is not
   spent; a spent quota returns 429.
6. **Relationship.** OpenFGA checks whether the subject holds the relation on
   that exact object. This is the only network call, so it runs last.

`access.Pipeline` runs steps 3 to 6 in order, cheapest first, and stops at the
first refusal. Every request leaves exactly one decision record: who, the
declared route pattern (never the raw path), the object, and a verdict for each
check that ran. Checks that never ran are left out of the record rather than
marked as passed. Each refusal carries a closed reason code
(`insufficient_credential_scope`, `relation_absent`, ...). When OpenFGA cannot
be reached the request fails closed with a 503 (`graph_unavailable`); it is
never allowed.

## Status

**Alpha (`0.0.x`).** There is no compatibility promise between releases yet, so
pin an exact version in your `go.mod`. The core security invariants are tested:
a recognised but invalid credential never falls through to a weaker one, and
client secrets are always stored as argon2id hashes.

## Quick start

The fastest way to see AxA working is [`examples/gin-basic`](examples/gin-basic):
a Gin API behind AxA's browser sign-in, using one Postgres and a mock IdP.

```sh
cd examples/gin-basic
docker compose up -d          # Postgres on :5433
go run .                      # the API on http://localhost:8081
```

The example's whole guard is one middleware over AxA's session lookup:

```go
// requireSession is the whole of "behind our auth" for this API: a live
// session cookie, or 401.
func requireSession(auth *web.Handlers) gin.HandlerFunc {
	return func(c *gin.Context) {
		sess, ok := auth.SessionFrom(c.Request)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "sign in first"})
			return
		}
		c.Set(sessionKey, sess)
		c.Next()
	}
}
```

A route behind it reads who is calling:

```go
api := r.Group("/api", requireSession(auth))
api.GET("/hello", func(c *gin.Context) {
	who := session(c)
	c.JSON(http.StatusOK, gin.H{"hello": who.Subject, "org_id": who.OrgID})
})
```

Need your own UI? [`examples/custom-login`](examples/custom-login) puts a
designed login page over the same flow. Building agents?
[`examples/agents`](examples/agents) signs in three of them, built with the
Claude Agent SDK, the Copilot SDK and LangChain, each as its own client.

## Design: seams and state

**AxA runs sign-in and access checks. The host supplies three things:**

- **A database.** AxA ships the Postgres stores for everything it keeps: users,
  orgs, sessions, personal access tokens, magic links and agent clients
  (`pgstore`). You pass in an opened `*sql.DB`. Each store sits behind a small
  interface, such as `PATLookup` or `MagicLinkStore`, so a test or another
  database can stand in; you do not write one to get started.
- **Delivery.** AxA decides when an email goes out; your `Notifier` sends it.
- **Your product's rules.** Which role, plan or token scope may call which
  route is yours to check before a request reaches AxA's handlers. AxA then
  checks that what the request names belongs to the caller's org.

**You own the database.** AxA ships a Postgres store (`pgstore`), but it never
migrates or takes over your database:

- You pass in an opened `*sql.DB`.
- `pgstore.Schema()`, `dex.Schema()` and `fga.Schema()` return the reference DDL.
- You fold those tables into your own migration pipeline.

So your own tables, such as `tenants` or `workspaces`, can reference AxA's
`users` and `organizations` with ordinary foreign keys.

## Secrets broker

[`secrets`](secrets) hands a value from an upstream secret store (Google Secret
Manager in [`secrets/google/gcp`](secrets/google/gcp)) to a caller that has proved who it is
and holds an exact grant, recording every attempt. It uses only the standard
library and is independent of the sign-in packages.
[`examples/secrets`](examples/secrets) serves one secret to one granted caller.

[`secrets/rotation`](secrets#rotation) changes a secret with no moment where
the value in use stops working: introduce a new value, promote it, retire the
old, with a gate proving each step. It ships one kind,
[`pgroles`](secrets/rotation/kube/pgroles), which rotates a Postgres password
held in a Kubernetes Secret by alternating two login roles.

## HTTP middleware

[`middleware`](middleware) wraps any `http.Handler` with the protection a public
site needs and uses only the standard library. `Headers` sets
`X-Content-Type-Options`, `Referrer-Policy`, same-origin framing and, if you ask
for it, HSTS. `Crawl` answers `/robots.txt` and `/sitemap.xml` from
configuration. On any host that is not the canonical one it serves
`Disallow: /`, returns 404 for the sitemap and sends `X-Robots-Tag: noindex` on
every response. `Crawl.Head()` renders the search-console verification tags for
the host to put in each page.

## Route policy for gin

`ginauthz.NewBuilder` declares one rule per route (public, authenticated, org
role, object relation, operator, agent ingest, self), with options for a token
scope ceiling, `SessionOnly`, a metered quota, a consent exemption and an opaque
product tier. The built `Registry` is the `Policy` `ginauthz.Middleware`
consults; a route with no row is refused, and `AssertComplete(reg,
engine.Routes())` at boot refuses to start a router that mounted one.

## MCP clients

Set `dex.Config.MCP` and the broker becomes the authorization server for
[MCP](https://modelcontextprotocol.io) clients that have never been set up
against it:

```go
// mcpServers are the MCP endpoints this broker may issue tokens for. A token
// names one of them as its audience, and is good there and nowhere else.
type mcpServers map[string]bool

func (m mcpServers) Known(_ context.Context, uri string) bool { return m[uri] }

broker, err := dex.New(dex.Config{
	IssuerURL:   issuer,
	DatabaseURL: os.Getenv("DATABASE_URL"),
	MCP: dex.MCPConfig{
		Resources:           mcpServers{"https://example.com/mcp": true},
		DynamicRegistration: true,
	},
})
```

`Resources` is any `dex.MCPResources`; leaving it nil turns all of this off.
`DynamicRegistration` serves `POST <issuer>/register` and is off by default,
because that endpoint is unauthenticated and every call stores a client.

With it set:

- **Discovery** at `<issuer>/.well-known/openid-configuration` also advertises
  `client_id_metadata_document_supported`, `authorization_response_iss_parameter_supported`,
  `code_challenge_methods_supported: ["S256"]`, `none` as a token endpoint auth
  method, and `registration_endpoint` when registration is on. The broker's
  handler answers the same document at the RFC 8414 path
  `/.well-known/oauth-authorization-server<issuer path>`; route that path from
  your site root to `Broker().Handler()` unchanged.
- **Client ID metadata documents**: a `client_id` that is an https URL is
  fetched (5 s, 64 KiB, no redirects, through `Config.DialControl`, or public
  addresses only when that is nil), must name its own URL as `client_id`, and
  is cached for its `Cache-Control`/`Expires` lifetime, at most 24 h (5 min
  when it sets neither).
- **Registration** (RFC 7591) creates public clients only, with
  `token_endpoint_auth_method: none` and https or loopback-http redirect URIs.
  Their ids start `mcp-client-`.
- **Resource indicators** (RFC 8707): `resource=<uri>` on `/auth` and `/token`
  becomes Dex's `audience:server:client_id:<uri>` scope plus `openid`, so the
  tokens' `aud` holds the resource (with the client as `azp`). A resource
  `Known` refuses is `invalid_target`; one resource per request.
- **URL and registered clients** must use S256 PKCE, may use only the
  `authorization_code` and `refresh_token` grants, and refresh with no secret.
- **`iss`** (RFC 9207) is added to every authorization response redirect.

For per-tenant endpoints served at `Base + <tenant>`, `dex.MCPResourceServer`
is that resource server's token check: it authenticates a token only on the
endpoint its `aud` names, refuses it on any other (a final refusal, not a pass
to the next provider), and `Challenge` sets the RFC 9728 `WWW-Authenticate` that
points a refused client at the endpoint's protected-resource metadata. What the
user may do there is still yours to decide.

A CLI that signs a person in with the device grant gets a token for its own
client id; `authn.ClientTokenProvider` accepts exactly those, with the org the
request acts in read from a header you name.

## CI sign-in

A test suite running in CI can sign in with the OIDC token its CI system signs
for the job, so no test password is stored or shared. The broker verifies the
token by RFC 8693 token exchange through one OIDC connector, and admits only
the jobs its allowlist names:

```go
// Allow repositories by id. A name passes for whoever registers it after
// a rename or a delete.
ci, err := axa.GitHubActions("123456789").Connector(issuer)
if err != nil {
	log.Fatal(err)
}

broker, err := dex.New(dex.Config{
	IssuerURL:   issuer,
	DatabaseURL: os.Getenv("DATABASE_URL"),
	Connectors:  []axa.Connector{ci},
})
```

Then set `handlers.ExchangeConnectorID = axa.CIConnectorID`, which mounts
`POST /api/auth/exchange`. Both broker snippets compile as one example in
[`dex/example_test.go`](dex/example_test.go).

The job, granted `permissions: id-token: write`, trades its token for the
session cookie:

```sh
curl -sS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$BASE_URL" | jq -r .value > token
curl -sS -c cookies -H 'x-armornet-csrf: 1' \
  -d "{\"subject_token\":\"$(cat token)\"}" "$BASE_URL/api/auth/exchange"
```

The first exchange signs the job up, as a person's first sign-in would.

A job joins another org the way a person who is already signed in does. An
admin creates a `user` invite whose binding is the job's subject (the
`subject` its session reports) rather than an email. The job accepts it with
`POST /api/auth/invites/accept {"token": …}`, then enters that org with an
exchange that names it, `{"subject_token": …, "org_id": …}`. That exchange
signs in only to an org the job already belongs to, never to one it would
join. A binding with `@` is an address, which the provider proves at sign-in,
so `/invites/accept` never accepts one.

- **Allow by id, never by name.** `GitHubActions` checks `repository_id`: a
  repository's name passes for whoever registers it after a rename or delete.
  `CILogin` takes any issuer, claim and allowlist, and refuses an empty
  allowlist, since the issuer signs every job of every customer it has.
- **No audience check.** Dex skips it for exchanged tokens, so a token minted
  by any workflow of an allowed repository, for any audience, signs in for the
  few minutes it lives. Anyone who can add a workflow there can usually push
  code too; if not, keep this off.
- **One route.** Without `ExchangeConnectorID` the route is not mounted.

## SCIM provisioning

[`directory`](directory) hands an org's memberships to its own IdP, and
[`scim`](scim) is the SCIM 2.0 endpoint Okta and Entra push to. An org is in
one of two modes. In `off` nothing changes: people join by invite as before.
In `scim` the directory decides who is in the org and with which role.

```go
dir, err := directory.New(directory.Config{
	Store:      pgstore.NewDirectoryStore(db),
	Roles:      directory.Roles{"owner", "admin", "member"}, // highest first
	Sealer:     sealer,     // required: rows hold names and emails
	Connectors: orgStore,   // which connectors are the org's own
	OnRemoved:  revokeMine, // drop what you granted the person in that org
	OnChange:   audit,      // every change, never an email or a name
})
if err != nil {
	return err
}

handlers.Directory = dir // sign-in links people and asks the directory
admin.Directory = dir    // settings, group roles, cut-over, SCIM token
srv := &scim.Server{Directory: dir, Base: "https://example.com/scim/v2"}
// mount srv.Routes() outside your session chain: each checks its own bearer
```

- **Sealed, with keyed lookups.** Every attribute that names a person is one
  sealed blob. SCIM's `eq` filters run on HMAC indexes keyed by a random
  per-org key, stored sealed, so one email indexes differently in two orgs.
- **People link at sign-in.** A pushed user becomes a person the first time
  someone signs in through one of the org's own connectors (never a global
  one) with a verified email equal to the pushed `userName`. A linked row is
  never relinked.
- **The token turns on provisioning; the mode turns on authority.** Pushes are
  stored in any mode. Moving to `scim` is a preview and a commit that refuses
  to leave no owner or to remove the caller.
- **Removal ends everything in that org**: the membership row, the org's
  sessions and personal access tokens, then `OnRemoved`. `active=false` only
  suspends: the row, sessions and PATs go, grants stay. The last holder of
  the top role is never removed by a push: a group change is held and
  reported, and deleting or deactivating them answers the IdP 409.
- **Authorize the admin routes as owner-only writes.** `web.Admin`'s directory
  routes trust your policy like every Admin route. Reads can be your admin
  role; every write (the token, group roles, the default role, the mode) hands
  out roles up to the top one, so give it only to that role. The same goes for
  writes to the org's connectors: a verified email from one links a sign-in to
  a provisioned seat, so whoever can add or repoint a connector can claim any
  seat not yet linked.

## Account and org admin

`web.Admin` serves a person's personal access tokens and an org's profile,
members, invites, domain allowlist, sign-in connectors, agent clients and
agent sign-in settings. Mount its `Routes()` behind
your own authorization (one policy row per route), and attach who is calling
with `web.WithCaller`: the user, the org they act in, their role there, and a
token caller's own scopes. Admin then checks every hop below your decision: the
org in the path must be the caller's, a token never exceeds whoever issues it,
and a connector is touched only through an org that has it. Give it a
`ProbeClient` that cannot reach internal addresses; the issuer a connector
test fetches is an org admin's input.

Each group of routes is on when its store is set and answers 503 when it is
not, so the route table is the same for every host. The stores are AxA's own
(`pgstore`); what you supply is your product's part:

| Field | What you supply |
|---|---|
| `Scopes` | the scopes a token may carry, as an `authn.ScopeCatalog` |
| `Clients` | a `clients.Minter` over your broker and a `ClientRegistry` |
| `OnClientChange`, `OnPATChange` | what to do when a credential changes, such as warning its owner |
| `Enroll` | your `enroll.Service`, for the approval routes |
| `StepUp` | `Handlers.StartStepUp` |

`web.SeatCaller` decides which org a caller acts in, for the `Caller` you
attach. It fails closed: an org a credential names counts only if the caller
is a member, a session is never seated in an org it did not pick, a token
with no org uses a sole membership only when there is exactly one, and an
agent acts in the org its token names.

## Agent clients

An agent signs in with a client id and secret. `clients.Minter` is the one
place they are made, rotated and revoked: every client it mints is recorded
in a registry with its org and who made it, and a client with no registry row
cannot be shown, rotated or revoked through it. The id is
`agent:<org>:<id>`; the org prefix is the server's, so a caller can name
neither another org's client nor one of your own.

```go
minter := &clients.Minter{
	Clients:  clients.FromBroker(svc.Broker()),
	Registry: pgstore.NewClientRegistry(db),
}
admin := &web.Admin{Clients: minter, Workloads: pgstore.NewWorkloadStore(db)}
```

The routes are under `/api/admin/orgs/{org_id}/agent-clients`, for an org
admin. `cli` is the commands for them, its own module because it draws with
Showcase's terminal layer (`github.com/ArmornetIO/showcase/tui`); `cli/cmd/identity`
is the binary, and a host with its own binary mounts the same commands with
`cli.Lookup`:

```console
$ export AXA_SERVER=https://id.example.com AXA_TOKEN=<a personal access token>
$ identity client create -name build-agent
$ identity client list -o json
$ identity client secret create build-agent
$ identity token create ci -scopes agents:read -expires 720h
$ identity tui client          # a live table; D revokes the selected row
```

A secret is shown once. Replacing a secret stops the old one signing in at
once; revoking a client stops it signing in at once. Neither recalls a token
already issued, which works until it expires, so keep token lifetimes short
(`dex.Config.IDTokensValidFor`).

## Machine enrollment

`enroll` is a device grant (RFC 8628) that ends in a client credential, so an
installer gets one without anyone copying a secret. Dex's own device grant
hands the device the approver's tokens; here the machine runs as itself, owned
by the tenant it was approved for.

```go
svc, err := enroll.New(enroll.Config{
	Store:           pgstore.NewEnrollmentStore(db),
	Sealer:          sealer,           // required: approved rows hold a secret
	Minter:          minter,           // yours: Mint(ctx, orgID, name), Revoke
	VerificationURI: "/agents/enroll", // your approval page; ?code= is appended
})
if err != nil {
	return err
}

// Public: a machine asking to enroll has nothing to sign in with yet.
mux.HandleFunc("POST /enroll/device/code", svc.DeviceAuthorization)
mux.HandleFunc("POST /enroll/token", svc.Token)
```

Your approval page shows `svc.Pending(ctx, code)`, the hostname the machine
sent. Once you have decided the signed-in person may act for `orgID`, it calls
`svc.Approve(ctx, code, orgID)`. `web.Admin` has that page's two routes
(`{org}/agent-enroll/{user_code}`) when you set `Enroll`: it refuses a token
caller, and records the approver as the client's maker.

The machine is any RFC 8628 client: `deviceauth.Client` with
`Params: url.Values{"hostname": {host}}` and `WaitJSON` into
`enroll.Credentials`. The approver is the host's to authorize; require a
signed-in session rather than a token, since approving acts as the person at
the machine.

## Development

AxA is split into several modules (`authn`, `authz`, `ginauthz`, `secrets`,
`secrets/gcp`, `secrets/google`, `secrets/rotation/kube` and each example), so `./...` from the root doesn't reach them
all. To vet and test everything:

```sh
for m in . authn authz ginauthz secrets secrets/gcp secrets/google secrets/rotation/kube examples/agents examples/gin-basic examples/secrets; do
  (cd $m && go vet ./... && go test ./...)
done
```

## Security and license

- **Security:** to report a vulnerability privately, see [SECURITY.md](SECURITY.md).
- **License:** [Apache-2.0](LICENSE).

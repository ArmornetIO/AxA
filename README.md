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

Its whole guard is a ten-line `requireSession` middleware over AxA's session
lookup, and a protected route reads the signed-in principal from it:

```go
api := r.Group("/api", requireSession(auth))
api.GET("/hello", func(c *gin.Context) {
	sess := c.MustGet("session").(authn.SessionRecord)
	c.JSON(http.StatusOK, gin.H{"hello": sess.Subject, "org_id": sess.OrgID})
})
```

Need your own UI? [`examples/custom-login`](examples/custom-login) puts a
designed login page over the same flow.

## Design: seams and state

**The module defines seams; the host implements them.** AxA handles the state
machines of authentication and authorization. Persistence, delivery (such as
sending email) and your domain decisions are interfaces you implement, such as
`PATLookup`, `MagicLinkStore` and `Notifier`.

**You own the database.** AxA ships a Postgres store (`pgstore`), but it never
migrates or takes over your database:

- You pass in an opened `*sql.DB`.
- `pgstore.Schema()`, `dex.Schema()` and `fga.Schema()` return the reference DDL.
- You fold those tables into your own migration pipeline.

So your own tables, such as `tenants` or `workspaces`, can reference AxA's
`users` and `organizations` with ordinary foreign keys.

## Secrets broker

[`secrets`](secrets) hands a value from an upstream secret store (Google Secret
Manager in [`secrets/gcp`](secrets/gcp)) to a caller that has proved who it is
and holds an exact grant, recording every attempt. It uses only the standard
library and is independent of the sign-in packages.
[`examples/secrets`](examples/secrets) serves one secret to one granted caller.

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
type MCPResources interface {
	Known(ctx context.Context, uri string) bool // is uri a registered MCP server?
}

dex.Config{
	// ...
	MCP: dex.MCPConfig{
		Resources:           registry, // nil leaves all of this off
		DynamicRegistration: true,     // serve POST <issuer>/register; off by default
	},
}
```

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
ci, err := axa.GitHubActions("123456789").Connector(issuerURL) // repository_id
// add ci to the broker's connectors, then:
handlers.ExchangeConnectorID = axa.CIConnectorID // mounts POST /api/auth/exchange
```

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
mux.HandleFunc("POST /enroll/device/code", svc.DeviceAuthorization) // public
mux.HandleFunc("POST /enroll/token", svc.Token)                     // public
// On your approval page, once you have decided the signed-in person may act
// for orgID: svc.Pending(ctx, code) to show the hostname, svc.Approve(ctx, code, orgID).
```

The machine is any RFC 8628 client: `deviceauth.Client` with
`Params: url.Values{"hostname": {host}}` and `WaitJSON` into
`enroll.Credentials`. The approver is the host's to authorize; require a
signed-in session rather than a token, since approving acts as the person at
the machine.

## Development

AxA is split into several modules (`authn`, `authz`, `ginauthz`, `secrets`,
`secrets/gcp` and each example), so `./...` from the root doesn't reach them
all. To vet and test everything:

```sh
for m in . authn authz ginauthz secrets secrets/gcp examples/gin-basic examples/secrets; do
  (cd $m && go vet ./... && go test ./...)
done
```

## Security and license

- **Security:** to report a vulnerability privately, see [SECURITY.md](SECURITY.md).
- **License:** [Apache-2.0](LICENSE).

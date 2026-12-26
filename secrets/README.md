# secrets

`secrets` hands secret values from upstream stores to callers that have proved
who they are, one exact grant at a time. It is its own module, uses only the
standard library, and imports nothing else from AxA (`TestSecretsLayering`),
so a host can use it without the sign-in broker. Stores that need a cloud SDK
are nested modules beside it: `secrets/google` holds Google's, with `gcp`
(Secret Manager) and `workspace` (a keyless chain that acts as a customer's
service account from the host's own identity), and `secrets/aws` and
`secrets/azure` hold the other two clouds. `secrets/gcp` forwards to
`google/gcp` for one release and is then removed. The rest speak plain HTTPS
from this module (`NewKubeStore`, `NewVaultStore`, `NewConjurStore`,
`NewOnePasswordStore`, `NewDopplerStore`, `NewInfisicalStore`,
`NewBitwardenStore`).

```go
store, _ := gcp.New(ctx, gcp.Config{}) // Application Default Credentials
b, err := secrets.New(secrets.Config{
	Stores:   map[string]secrets.Store{"gcp": store},
	Mappings: map[string]secrets.Mapping{"db-password": {Store: "gcp", Location: "projects/P/secrets/db/versions/latest"}},
	Grants:   secrets.NewGrantTable(secrets.Grant{Subject: "ns/shop/sa/api", Secret: "db-password"}),
	Recorder: myRecorder, // durable: no record, no value
})
caller, err := verifier.Verify(ctx, bearerToken)
v, err := b.Get(ctx, caller, "db-password") // ErrRefused, ErrUnavailable or ErrRecord
```

What `Broker.Get` guarantees, in order:

1. **Grant first.** No grant and no such name are the same `ErrRefused`, so a
   caller cannot probe which secrets exist. `Grants` is asked for names the
   broker does not map too, so a refusal takes as long either way. With the
   built-in `GrantTable`, grants match subject and name exactly; there are no
   wildcards.
2. **Record before read.** The attempt is recorded before the store is read,
   and the outcome after. If either write fails the caller gets `ErrRecord`
   and no value: nothing is served that the record cannot show.
3. **Errors carry no value.** A store failure is `ErrUnavailable` (retry) or
   `ErrRefused`; upstream error text, which can quote the request, never
   reaches the caller. A `Record` has no field for a value.
4. **`Value` redacts itself** when formatted, logged or marshalled to JSON;
   only `Value.Bytes` holds the secret.

The seams the host fills:

| Seam | Built in | The host's choice |
|---|---|---|
| `Verifier` | `NewKubeVerifier`: Kubernetes TokenReview, audience-bound, caller `ns/<namespace>/sa/<name>` | any other proof of identity; an error ends the request |
| `Grants` | `GrantTable`, exact match, default deny; `NewRemoteGrants`, which asks a policy service per read | where grants are reviewed and stored. With `axa/access`, `access.SecretPolicy` decides each read through the authorization pipeline and records the decision |
| `Recorder` | none | where access records go; it is never given a value |
| `Store` | the ten above | any other store: `Get` a location, `List` its secrets |

`Store.List` returns metadata only (location, tags, created, changed,
rotated) and never reads a value; each store uses the provider's metadata
endpoint, and the tests fail a `List` that touches a value path. A store that
may read but not list returns `ErrListDenied`, so a host can still show the
locations it maps.

## Deciding by policy

`Grants.Allowed` gives one of three answers, and the broker turns each into
what the caller sees:

| `Allowed` returns | `Broker.Get` returns | Recorded as |
|---|---|---|
| `nil` | the value | `served` |
| `ErrRefused` | `ErrRefused` | `refused`, `no_grant` |
| `ErrUnavailable`, or any other error | `ErrUnavailable` | `failed`, `policy_unavailable` |

Nothing defaults to permit: a policy that cannot answer is a read worth
retrying, never a value and never a refusal. The broker asks outside its lock,
so a slow policy does not hold up `Replace`.

To keep the policy in another process, mount the handler there and point the
broker at it:

```go
// the policy service
mux.Handle("POST "+secrets.DecidePath, secrets.DecideHandler(policy, brokerVerifier))

// the broker
grants, err := secrets.NewRemoteGrants(secrets.RemoteConfig{
	URL:       "https://policy.internal" + secrets.DecidePath,
	TokenFile: "/var/run/secrets/tokens/policy", // the broker's own token, re-read per ask
})
```

`brokerVerifier` proves the broker that is asking, not the caller the question
is about; if it proves an org for the broker, the question is about that org
whatever the request says. The request is
`{"caller":{"kind","subject","org","pod"},"secret":"<name>"}` and the answer
`{"verdict":"permit"}` or `{"verdict":"refuse"}`. A 503, any other status, an
unknown verdict or a transport error is `ErrUnavailable` to the broker. The
client needs an `https` URL and does not retry.

In the same process as `axa/access`, skip HTTP:

```go
grants, err := access.SecretPolicy(access.SecretPolicyConfig{
	Service:    svc,      // your access.Service: graph and decision sink
	ObjectType: "secret", // the type in your authorization model
	Relation:   "reader",
	Subject:    func(c secrets.Caller) access.Subject { /* your caller → your subject */ },
})
```

The name the broker is asked for is the object id checked, so name secrets by
what your model stores.

`Broker.Replace` swaps mappings and grants atomically for a config change; a
read in flight finishes on the old ones. `ParseRefresh` reads the hint a
consumer gets for how long it may keep a value (`never`, `every_use`, or 1m to
24h). [`examples/secrets`](../examples/secrets) is the whole thing behind one HTTP
handler, runnable against one Secret Manager secret.


## Rotation

[`rotation`](rotation) changes a secret without a moment where the value in
use stops working. Every rotation takes the same three phases: **introduce**
a new value beside the old, **promote** it to the one in use, **retire** the
old. Each phase has a gate that proves it worked, and the caller runs the next
phase only once the gate passes. **Rollback** returns to the previous value
and is refused once retire has run. The package is standard library only, and
it imports nothing from the broker.

A `Kind` is one way of holding two accepted values at once. It acts on a
`Declaration` (where the secret lives and what reads it) and never on anything
the declaration does not name. Every phase is a no-op when it already ran for
the same `RunID`, so a phase re-sent after a lost connection changes nothing.
Results carry `Fingerprint`s, the first 12 hex characters of a value's
SHA-256, and never the value.

### Postgres passwords: `rotation/kube/pgroles`

`pgroles` rotates an application's Postgres password with no failed
connections, for an application that reads its DSN from a Kubernetes Secret.
It is in the nested module `rotation/kube`, together with the Kubernetes calls
it makes (read and update a Secret, restart a Deployment, find the pods still
running from before a change), so only a host that uses it links client-go.

A Postgres role holds one password, so the overlap needs two login roles. The
application logs in as `<owner>_blue` or `<owner>_green`, and every session
acts as `<owner>` (`ALTER ROLE … SET role`), so objects a migration creates
stay owned by the owner whichever login created them.

| Phase | Action | Gate |
|---|---|---|
| introduce | Create the two logins on the first run. Set a fresh password on the idle one, and write its DSN to the URL Secret's `url.next` | Logging in as the idle login works and acts as the owner |
| promote | Move `url` to the idle login, keep the old DSN in `url.previous`, restart every declared Deployment | Every Deployment has rolled out, and no pod that reads the Secret started before promote |
| retire | `ALTER ROLE <old> WITH NOLOGIN PASSWORD NULL` | No session of the old login is left in `pg_stat_activity` |
| rollback | Move `url` back to `url.previous` and restart the Deployments | |

Passwords reach Postgres only as SCRAM-SHA-256 verifiers computed in process,
because Postgres logs a failing statement verbatim. The run's state lives in
the URL Secret's keys and annotations, so the process running the phases can
restart between them.

```go
k := pgroles.New(kube.Lazy(), 5*time.Minute, nil) // in-cluster client, rollout timeout, lib/pq
d := rotation.Declaration{
	RunID: "2026-12-06-1", SecretID: "shop-db", Kind: pgroles.Name,
	Locations: []rotation.Location{
		{Role: "url", Namespace: "shop", Secret: "postgres-url", Keys: []string{"url"}},
		{Role: "admin", Namespace: "shop", Secret: "postgres-admin"}, // the owner's password, key POSTGRES_PASSWORD unless Keys says otherwise
	},
	Dependents: []rotation.Dependent{{Namespace: "shop", Name: "api"}},
	Database:   &rotation.Database{Host: "db.example.com", Name: "shop", Owner: "shop"},
}
for _, p := range k.Phases() {
	if _, err := k.Act(ctx, p, d); err != nil {
		return err // before retire, k.Act(ctx, rotation.Rollback, d) puts the old login back
	}
	for {
		g, err := k.Gate(ctx, p, d)
		if err != nil || (!g.OK && !g.Pending) {
			return fmt.Errorf("%s gate: %v %s", p, err, g.Detail)
		}
		if g.OK {
			break
		}
		time.Sleep(10 * time.Second)
	}
}
```

The service account running it needs `get` and `update` on the two Secrets,
`get` and `patch` on the Deployments, and `list` on pods in their namespace.
pgroles connects as the owner, with the admin Secret's password, to create and
alter the two logins, so the owner must be able to create roles that are
members of it. The superuser the official Postgres image creates from
`POSTGRES_USER` can.

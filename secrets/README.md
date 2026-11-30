# secrets

`secrets` hands secret values from upstream stores to callers that have proved
who they are, one exact grant at a time. It is its own module, uses only the
standard library, and imports nothing else from AxA (`TestSecretsLayering`),
so a host can use it without the sign-in broker. Each cloud's `Store` is a
nested module beside it; `secrets/gcp` is the only one so far.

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
   caller cannot probe which secrets exist. Grants match subject and name
   exactly; there are no wildcards.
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
| `Grants` | `GrantTable`, exact match, default deny | where grants are reviewed and stored |
| `Recorder` | none | where access records go; it is never given a value |
| `Store` | `secrets/gcp` | other clouds |

`Broker.Replace` swaps mappings and grants atomically for a config change; a
read in flight finishes on the old ones. `ParseRefresh` reads the hint a
consumer gets for how long it may keep a value (`never`, `every_use`, or 1m to
24h). [`examples/secrets`](../examples/secrets) is the whole thing behind one HTTP
handler, runnable against one Secret Manager secret.


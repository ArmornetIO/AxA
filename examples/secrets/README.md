# secrets

One HTTP endpoint that hands one Google Secret Manager secret to the one caller
granted it, built from `axa/secrets` and `axa/secrets/gcp` alone:

- `GET /secrets/{name}` with `Authorization: Bearer <token>`,
- the caller is proven by a `Verifier`, then the `Broker` checks the grant,
  records the attempt, reads Secret Manager and records the outcome,
- each access record is one JSON line on stderr, never with the value.

## Run it locally

You need a Google Cloud project with a secret in it, and an identity that may
read it (`roles/secretmanager.secretAccessor` on that secret). Locally that is
your own gcloud login:

```sh
gcloud auth application-default login
export SECRET_LOCATION=projects/<project>/secrets/<secret>/versions/latest
export DEV_TOKEN=$(openssl rand -hex 16)
go run .                                          # http://127.0.0.1:8082

curl -H "Authorization: Bearer $DEV_TOKEN" http://127.0.0.1:8082/secrets/db-password
curl -H "Authorization: Bearer wrong"      http://127.0.0.1:8082/secrets/db-password  # 401
curl -H "Authorization: Bearer $DEV_TOKEN" http://127.0.0.1:8082/secrets/other        # 403
```

`DEV_TOKEN` stands in for a real proof of identity: whoever holds it reads the
secret. Use it on a laptop only.

## Run it in a pod

Set `KUBE_AUDIENCE` instead of `DEV_TOKEN`. Callers then send a projected
service account token minted for that audience, and the example proves it with
the Kubernetes TokenReview API, so the grant names a service account:
`GRANT_SUBJECT=ns/<namespace>/sa/<name>`. The example's own service account
needs `system:auth-delegator` to call TokenReview, and its Workload Identity
needs read on the secret. Serve it over TLS: this example listens in plain
HTTP so it runs with nothing else set up.

| Variable | Default |
|---|---|
| `SECRET_LOCATION` | required: `projects/P/secrets/S/versions/V` |
| `SECRET_NAME` | `db-password`, the name callers ask for |
| `GRANT_SUBJECT` | `ns/default/sa/app`, the one caller allowed to read it |
| `DEV_TOKEN` | the one token accepted, as `GRANT_SUBJECT` (local only) |
| `KUBE_AUDIENCE` | set in a pod to prove callers by TokenReview instead |
| `POLICY_URL` | unset. Set to an `https` `secrets.DecideHandler` URL to ask it on every read instead of using the one grant |
| `POLICY_TOKEN_FILE` | with `POLICY_URL`: the file holding this broker's token for the policy service |
| `ADDR` | `127.0.0.1:8082` |

## What to read

- `main.go`: `run` is the whole wiring; `newHandler` maps the broker's three
  errors to 403, 503 and 503.
- `main_test.go`: the same handler against an in-memory store, so it runs with
  no cloud: only the granted caller reads, a missing secret and a missing grant
  look the same, and every attempt is recorded.

## Things a real deployment should know

- **A missing grant and a missing secret are one answer.** Both are
  `secrets.ErrRefused`, so a caller cannot probe which names exist.
- **No record, no value.** The broker records the attempt before it reads the
  store and the outcome after; if either write fails, the caller gets
  `ErrRecord` and nothing else. Make the `Recorder` durable.
- **`Value` redacts itself.** Formatting or logging one prints a placeholder,
  so a stray `slog` call leaks nothing. Write `Value.Bytes` only to the caller.
- **Grants are exact.** One subject, one secret, no wildcards.

Outside this repo, delete the `replace` lines in `go.mod` and require tagged
`secrets` and `secrets/gcp` releases.

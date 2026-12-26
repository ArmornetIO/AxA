# CLAUDE.md

AxA (Agent x Anything Authentication): a self-hostable identity broker for Go
services. README.md explains the design; these are the rules that cause real
bugs when broken.

## Rules

- **`authn/` and `authz/` are leaves**, each its own module, composed only by
  `access/`. `TestLayering` enforces it; a leaf importing up stops it shipping
  on its own.
- **The host implements the seams.** No package reads a host's environment or
  imports host code; persistence, delivery and domain decisions are interfaces.
- **`internal/dex` is a fork of upstream Dex.** Every change from upstream is
  marked `ARMORNET FORK` with the reason, so a later upstream merge can find it.
  Leave unmarked upstream code as upstream wrote it.
- **The schema is the host's to apply.** `pgstore`, `dex` and `fga` each
  return their DDL from `Schema()` and never migrate.
- **One minter for agent clients.** `clients.Minter` is the only thing that
  creates, rotates or revokes one, and it refuses a client with no registry
  row. A second path that writes Dex clients directly makes clients nobody
  can list or revoke.
- **Nothing of a host's product lives here.** Scopes, client ids, metric
  prefixes and who counts as an operator are fields the host sets
  (`web.Admin.Scopes`, `dex.CLIClientSeeder.ID`, `dex.Config.MetricPrefix`,
  `web.SeatCaller`'s hook). `examples/agents` must build with no import of
  the project AxA was extracted from; CI checks it.
- **`web.Admin` routes are rows.** A new route is a row in `Routes()` with a
  readiness guard (503 when its store is nil) and the checks below the host's
  decision: `inOrg`, then `orgAdmin` or `orgOwner`. `cli` (binary
  `cli/cmd/identity`) is the commands for them: one table of verbs that the
  printed output, `-o json` and the `tui` browser all read, so a new verb is
  one row there.
- **Credentials never fall through.** A provider that recognises its credential
  and rejects it ends the chain; it must not fall back to a weaker provider.

Constructors: a config struct and `New` when there is something to build or
validate; a plain literal when the zero value fails closed
(`authn.Service{Authenticators: …}`); options only for optional knobs; no
package globals.

## Testing

- `.`, `authn`, `authz`, `ginauthz`, `guard`, `middleware`, `secrets`, `secrets/gcp`, `secrets/google`, `secrets/rotation/kube`,
  `cli`, `examples/agents`, `examples/gin-basic` and `examples/secrets` each have their own `go.mod`: test each separately. `cli` requires Showcase's `tui` and is held out of the public sync until that module is tagged (`.github/oss-sync/axa/exclude`). A new nested module needs a `replace` in
  this `go.mod` and `examples/gin-basic`'s, and a line in CI, or its tests
  silently stop running.
- The LDAP connector tests need `DEX_LDAP_HOST` and skip without it.
- `pgstore`'s directory tests need `AXA_PG_URL` (a database with `pgstore.Schema()` applied) and skip without it.
- Dex's test certificates under `internal/dex/**/testdata` are upstream's public
  fixtures, not secrets.

## Style

Comments say why, never what.

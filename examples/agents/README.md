# agents

One API, three agents built with three different SDKs, and AxA telling them
apart. Each agent is its own OAuth client (`agent:demo-org:<name>`), trades its
secret for a 15-minute token with the `client_credentials` grant, and calls
`GET /api/whoami` with it.

Each agent file is whole on its own: the token exchange (standard library only),
the tool and the run. Copy one file and you have that SDK's agent.

| File | What it is |
|---|---|
| `main.go` | AxA: embedded Dex as the issuer, one client per agent, `/api/whoami` behind `authn.AgentTokenProvider`, `/authz/` answering Envoy's `ext_authz`, and the admin routes that manage the clients |
| `keycloak/realm.json` | The org's identity provider, a Keycloak realm the compose file imports: one service-account client per agent, and its groups |
| `bindings.yaml` | Which identity in the IdP may sign in as which agent |
| `idps/` | The same for Auth0 and Google: the agent's `idp_token()` and the mapping file |
| `mappings.yaml` | Which IdP group holds which relation on which object |
| `routes.yaml` | Which relation each route of the reports API needs |
| `model.fga` | The OpenFGA model: an agent can be a `viewer` of a `report` |
| `envoy.yaml` | Envoy in front of the reports API, asking AxA before it forwards |
| `api/` | The reports API's files, served by `python3 -m http.server`: no AxA code |
| `claude_agent.py` | [Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python) |
| `copilot_agent.py` | [Copilot SDK](https://github.com/microsoft/copilot-sdk) (`microsoft-copilot-sdk`, which replaces `github-copilot-sdk`) |
| `langchain_agent.py` | [LangChain](https://github.com/langchain-ai/langchain) with `langchain-anthropic` |

Each agent has two tools. `whoami` signs in with the agent's client secret and
calls the Go API directly. `read_q3_report` signs in with the agent's IdP token
(AxA holds no secret for it) and reads a report through Envoy, which asks AxA whether this agent
may.

## Run it

```sh
docker compose up -d                          # Postgres on :5434, Keycloak on :8084, Envoy on :8088
go run .                                      # AxA on :8082; writes agents.env. It waits for Keycloak to come up
python3 -m http.server 9000 --directory api   # the reports API, in another terminal
```

In a second terminal:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
set -a && . ./agents.env && set +a

python claude_agent.py        # needs ANTHROPIC_API_KEY (or a Claude Code sign-in)
python copilot_agent.py       # needs a GitHub account with Copilot
python langchain_agent.py     # needs ANTHROPIC_API_KEY
```

Each one prints something like `I'm signed in as agent:demo-org:claude`, and
the API logs one `whoami` line per agent with its own subject.

The Claude agent also prints the report. The other two get `403 relation_absent`:
their Keycloak group, `eng`, maps to nothing in `mappings.yaml`. Add a mapping for
`^idp:eng$`, restart `go run .`, and they can read it too. No Go changes.

## Manage the clients

Start the API with an operator token and the admin routes are mounted. The
`identity` command in `cli/cmd/identity` calls them:

```sh
ADMIN_TOKEN=dev-admin go run .

export AXA_SERVER=http://localhost:8082 AXA_TOKEN=dev-admin AXA_ORG=demo-org
go run ../../cli/cmd/identity client list
go run ../../cli/cmd/identity client create -name ci      # prints the secret once
go run ../../cli/cmd/identity client secret create claude  # replaces claude's secret
go run ../../cli/cmd/identity client delete <client-id>
```

Replacing or revoking a secret stops new sign-ins at once. A token the agent
already holds keeps working until it expires, 15 minutes here.

The operator token stands in for a real host's sign-in: the host decides who
the caller is and hands it to the routes as a `web.Caller`.

Without a token, or with a forged one, the API answers `401`:

```sh
curl -i localhost:8082/api/whoami
```

## Things a real app should know

- **Secrets are shown once.** AxA stores only an argon2id hash of each
  client secret, so this example rotates all three on every start and writes
  them to `agents.env` (`0600`). A real host hands each secret to its agent's
  secret store once.
- **The token proves who, not what.** `/api/whoami` checks that the caller is
  a valid agent. Deciding what each agent may touch is `ginauthz` and OpenFGA.
- **Reach the reports API only through Envoy.** It has no auth of its own;
  anything that can reach `:9000` directly is not checked.
- **Auth0 and Google need your own tenant.** Add the agent's identity to
  `bindings.yaml`, copy the mapping file from `idps/` over `mappings.yaml`, and
  swap `idp_token()` in the agent file. Google is keyless on Google Cloud: the
  agent holds no secret at all. Neither path has been run against a real tenant.
- **AxA waits for the IdP at startup.** If no connector opens it retries with
  exponential backoff for up to two minutes (`dex.Config.ConnectorWait`).
- **Agent ids.** The id after the org is a name here so the log reads well; a
  real deployment uses a fresh uuid per agent.

| Variable | Default |
|---|---|
| `DATABASE_URL` | `postgres://postgres:axa@localhost:5434/axa?sslmode=disable` |
| `BASE_URL` | `http://localhost:8082` |
| `IDP` | `keycloak` (or `auth0`, `google`) |
| `IDP_ISSUER` (Keycloak) | `http://localhost:8084/realms/axa` |
| `AUTH0_DOMAIN`, `AUTH0_MGMT_CLIENT_ID`, `AUTH0_MGMT_CLIENT_SECRET` | Auth0 only: the tenant, and an application granted `read:client_grants` |
| `GATEWAY_URL` (agents only) | `http://localhost:8088` |

Outside this repo, delete the `replace` block in `go.mod` and require a tagged
AxA release.

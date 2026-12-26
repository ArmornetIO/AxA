import asyncio
import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from claude_agent_sdk import ClaudeAgentOptions, ResultMessage, create_sdk_mcp_server, query, tool

BASE = os.environ.get("BASE_URL", "http://localhost:8082")
CLIENT_ID = "agent:demo-org:claude"
_token, _replace_at = "", 0.0


def token() -> str:
    """Trade the client secret for a token (OAuth client_credentials) and keep it until it is about to expire."""
    global _token, _replace_at
    if time.time() < _replace_at:
        return _token
    # RFC 6749 §2.3.1: each half is form-encoded before Basic encoding.
    pair = f"{urllib.parse.quote(CLIENT_ID, safe='')}:{urllib.parse.quote(os.environ['CLAUDE_SECRET'], safe='')}"
    req = urllib.request.Request(
        f"{BASE}/dex/token",
        data=b"grant_type=client_credentials&scope=openid",
        headers={"Authorization": "Basic " + base64.b64encode(pair.encode()).decode()},
    )
    with urllib.request.urlopen(req) as r:
        body = json.load(r)
    # There is no refresh token in this grant: a minute before expiry, sign in again.
    _token, _replace_at = body["access_token"], time.time() + body["expires_in"] - 60
    return _token


def call_api() -> str:
    req = urllib.request.Request(f"{BASE}/api/whoami", headers={"Authorization": f"Bearer {token()}"})
    with urllib.request.urlopen(req) as r:
        return r.read().decode()

IDP = os.environ.get("IDP_ISSUER", "http://localhost:8084/realms/axa")
GATEWAY = os.environ.get("GATEWAY_URL", "http://localhost:8088")
_idp_token, _idp_replace_at = "", 0.0


def idp_token() -> str:
    """This agent's own identity, from its org's IdP. Keycloak: a service-account client's client_credentials grant."""
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": "claude",
        # The demo realm's secret (keycloak/realm.json); a real one comes from the agent's secret store.
        "client_secret": os.environ.get("IDP_CLIENT_SECRET", "claude-demo-secret"),
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(f"{IDP}/protocol/openid-connect/token", data=form)) as r:
        return json.load(r)["access_token"]


def token_from_idp() -> str:
    """Trade the IdP's token for an agent token (RFC 8693 token exchange). AxA holds no secret for this agent."""
    global _idp_token, _idp_replace_at
    if time.time() < _idp_replace_at:
        return _idp_token
    form = urllib.parse.urlencode({
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "client_id": CLIENT_ID,
        "connector_id": "idp",
        "subject_token": idp_token(),
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(f"{BASE}/dex/token", data=form)) as r:
        body = json.load(r)
    _idp_token, _idp_replace_at = body["access_token"], time.time() + body["expires_in"] - 60
    return _idp_token


def read_report(name: str) -> str:
    # The name reaches a URL, so it is encoded as one path segment.
    url = f"{GATEWAY}/reports/{urllib.parse.quote(name, safe='')}"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": f"Bearer {token_from_idp()}"})) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        # A refusal's reason code is the answer the model should see.
        return f"{e.code} {e.read().decode()}"


@tool("whoami", "Ask the API which agent you are signed in as", {})
async def whoami(args):
    # urllib blocks, and this handler runs on the SDK's event loop.
    text = await asyncio.to_thread(call_api)
    return {"content": [{"type": "text", "text": text}]}


@tool("read_q3_report", "Read the Q3 report", {})
async def read_q3_report(args):
    text = await asyncio.to_thread(read_report, "q3")
    return {"content": [{"type": "text", "text": text}]}


options = ClaudeAgentOptions(
    tools=[],  # no built-in tools: this agent can only call the API
    mcp_servers={"api": create_sdk_mcp_server("api", tools=[whoami, read_q3_report])},
    allowed_tools=["mcp__api__whoami", "mcp__api__read_q3_report"],
)


async def main():
    async for msg in query(prompt="Call whoami, then read the Q3 report. Tell me who you are signed in as and what the report says.", options=options):
        if isinstance(msg, ResultMessage):
            print(msg.result)


asyncio.run(main())

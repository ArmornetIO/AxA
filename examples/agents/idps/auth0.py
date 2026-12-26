"""Auth0 in place of Keycloak: replace idp_token() in an agent file with this one.

The agent is a machine-to-machine application, authorized for an API whose
identifier is "axa-agents". Its groups are the scopes it is granted on that API.
Run AxA with IDP=auth0 AUTH0_DOMAIN=... AUTH0_MGMT_CLIENT_ID=... AUTH0_MGMT_CLIENT_SECRET=...
"""

import json
import os
import urllib.parse
import urllib.request


def idp_token() -> str:
    form = urllib.parse.urlencode({
        "grant_type": "client_credentials",
        "client_id": os.environ["AUTH0_CLIENT_ID"],
        "client_secret": os.environ["AUTH0_CLIENT_SECRET"],
        "audience": "axa-agents",
    }).encode()
    with urllib.request.urlopen(urllib.request.Request(f"https://{os.environ['AUTH0_DOMAIN']}/oauth/token", data=form)) as r:
        return json.load(r)["access_token"]

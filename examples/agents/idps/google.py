"""Google in place of Keycloak: replace idp_token() in an agent file with this one.

Keyless. On Google Cloud (Compute Engine, GKE, Cloud Run) the metadata server
signs a token for the service account the agent runs as, so the agent holds no
secret of any kind. Its groups are the Google Groups that service account is in.
Run AxA with IDP=google, as a principal that may read groups.
"""

import urllib.request


def idp_token() -> str:
    req = urllib.request.Request(
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
        "?audience=axa-agents&format=full",  # format=full adds the email the directory lookup needs
        headers={"Metadata-Flavor": "Google"},
    )
    with urllib.request.urlopen(req) as r:
        return r.read().decode()

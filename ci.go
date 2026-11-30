package axa

import (
	"errors"
	"strings"
)

// CIConnectorID is the connector a CI job's token is exchanged through. Hosts
// set web.Handlers.ExchangeConnectorID to it. It has no browser sign-in, so
// never offer it on a login page.
const CIConnectorID = "ci"

// GitHubActionsIssuer signs the OIDC token of every GitHub Actions job granted
// id-token: write.
const GitHubActionsIssuer = "https://token.actions.githubusercontent.com"

// CILogin lets a CI job sign in with the OIDC token its CI system signs for
// it, so a test suite needs no stored password: the job posts the token to
// web.Handlers' POST /api/auth/exchange and gets a session.
type CILogin struct {
	// IssuerURL is the CI system's OIDC issuer.
	IssuerURL string
	// UsernameClaim is only the name an account shows.
	UsernameClaim string
	// GroupsClaim is what AllowedGroups is checked against. Name an immutable
	// claim (GitHub's repository_id), never a name that a rename or delete
	// hands to whoever registers it next.
	GroupsClaim   string
	AllowedGroups []string
}

// GitHubActions admits jobs of these repositories, by repository_id: the
// number in the repository page's octolytics-dimension-repository_id meta tag,
// or `gh api repos/OWNER/REPO --jq .id`.
func GitHubActions(repositoryIDs ...string) CILogin {
	return CILogin{
		IssuerURL:     GitHubActionsIssuer,
		UsernameClaim: "repository",
		GroupsClaim:   "repository_id",
		AllowedGroups: repositoryIDs,
	}
}

// Connector refuses an empty allowlist: the issuer signs every job of every
// customer it has, so with no allowlist anyone's job would sign in.
// dexIssuerURL is the broker's own issuer, not the CI system's.
func (c CILogin) Connector(dexIssuerURL string) (Connector, error) {
	if c.IssuerURL == "" || c.GroupsClaim == "" || len(c.AllowedGroups) == 0 {
		return Connector{}, errors.New("axa: CI login needs an issuer, a groups claim and allowed groups")
	}
	return Connector{ID: CIConnectorID, Name: "CI", Config: OIDCConnectorConfig{
		IssuerURL: c.IssuerURL,
		// Dex checks no audience on an exchanged token, so this names the
		// connector to Dex and nothing more.
		ClientID:    CIConnectorID,
		RedirectURI: strings.TrimRight(dexIssuerURL, "/") + "/callback",
		// Not "email": Dex then demands an email claim, and a job has none.
		Scopes:        []string{"profile"},
		UserNameKey:   c.UsernameClaim,
		GroupsKey:     c.GroupsClaim,
		AllowedGroups: c.AllowedGroups,
	}}, nil
}

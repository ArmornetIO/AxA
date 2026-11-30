package axa_test

import (
	"fmt"
	"testing"

	"github.com/ArmornetIO/axa"
)

// A test suite running in GitHub Actions signs in to a deployment with its
// job's own token. The host declares the connector beside its others and turns
// on the exchange route:
//
//	handlers.ExchangeConnectorID = axa.CIConnectorID
//
// and the workflow, granted `permissions: id-token: write`, posts its token:
//
//	curl -sS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
//	  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$BASE_URL" | jq -r .value > token
//	curl -sS -c cookies -H 'x-armornet-csrf: 1' \
//	  -d "{\"subject_token\":\"$(cat token)\"}" "$BASE_URL/api/auth/exchange"
func ExampleGitHubActions() {
	conn, err := axa.GitHubActions("123456789").Connector("https://auth.example.com/dex")
	if err != nil {
		panic(err)
	}
	cfg := conn.Config.(axa.OIDCConnectorConfig)
	fmt.Println(conn.ID, cfg.IssuerURL, cfg.GroupsKey, cfg.AllowedGroups)
	// Output: ci https://token.actions.githubusercontent.com repository_id [123456789]
}

func TestCILogin_RefusesNoAllowlist(t *testing.T) {
	if _, err := axa.GitHubActions().Connector("https://auth.example.com/dex"); err == nil {
		t.Fatal("accepted a CI login with no allowed groups")
	}
}

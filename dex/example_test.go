package dex_test

import (
	"context"
	"log"
	"os"

	"github.com/ArmornetIO/axa"
	"github.com/ArmornetIO/axa/dex"
)

// mcpServers are the MCP endpoints this broker may issue tokens for. A token
// names one of them as its audience, and is good there and nowhere else.
type mcpServers map[string]bool

func (m mcpServers) Known(_ context.Context, uri string) bool { return m[uri] }

// A broker that signs in CI jobs with the token their CI system signs, and is
// the authorization server for MCP clients nobody set up by hand.
func ExampleNew() {
	const issuer = "https://example.com/dex"

	// Allow repositories by id. A name passes for whoever registers it after
	// a rename or a delete.
	ci, err := axa.GitHubActions("123456789").Connector(issuer)
	if err != nil {
		log.Fatal(err)
	}

	broker, err := dex.New(dex.Config{
		IssuerURL:   issuer,
		DatabaseURL: os.Getenv("DATABASE_URL"),
		Connectors:  []axa.Connector{ci},
		MCP: dex.MCPConfig{
			Resources:           mcpServers{"https://example.com/mcp": true},
			DynamicRegistration: true,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := broker.Start(context.Background()); err != nil {
		log.Fatal(err)
	}

	// Then mount the exchange route on the host's handlers:
	// handlers.ExchangeConnectorID = axa.CIConnectorID
}

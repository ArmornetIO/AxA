package wire

import "strings"

// Trust is decided by where text sits in a request, never by what it says.
// Text the application or the person wrote is trusted: the system prompt, a
// user's own text, and the assistant's earlier turns. Text that came from
// somewhere else is not: what a tool returned, a document, a search result.
// The caller can mark more with the Armornet-Untrusted header, and can never
// unmark any of these.

// untrustedAnthropic reports whether an Anthropic content block carries text
// from outside the application.
func untrustedAnthropic(blockType string) bool {
	switch blockType {
	case "tool_result", "document", "search_result":
		return true
	}
	// Any other kind of tool result, named the way the API names them.
	return strings.HasSuffix(blockType, "_tool_result")
}

// untrustedOpenAI reports whether an OpenAI message role carries text from
// outside the application. "function" is the older name for "tool".
func untrustedOpenAI(role string) bool { return role == "tool" || role == "function" }

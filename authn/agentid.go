package authn

import "strings"

// An agent's OAuth2 client id, and so its token subject, is
// "agent:<org>:<agent>". The org segment is what binds a credential to its
// tenant everywhere it is checked, so it is built and read only here.
const agentIDPrefix = "agent:"

// NewAgentClientID is the client id an agent of orgID is minted under.
func NewAgentClientID(orgID, agentID string) string {
	return agentIDPrefix + orgID + ":" + agentID
}

// ParseAgentClientID splits an agent client id into its org and agent halves.
// ok is false for anything but exactly "agent:<org>:<agent>" with both halves
// non-empty, including the seeded system clients, which have no org.
func ParseAgentClientID(clientID string) (orgID, agentID string, ok bool) {
	parts := strings.Split(clientID, ":")
	if len(parts) != 3 || parts[0] != "agent" || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// AgentOfOrg reports whether clientID is an agent client id of orgID: the
// filter for picking one org's agents out of every client the broker holds.
func AgentOfOrg(clientID, orgID string) bool {
	org, _, ok := ParseAgentClientID(clientID)
	return ok && org == orgID
}

// LooksLikeAgentClientID reports the prefix only. It routes an UNVERIFIED
// value to the agent path; it never authorizes anything.
func LooksLikeAgentClientID(id string) bool { return strings.HasPrefix(id, agentIDPrefix) }

package authn

import "testing"

func TestParseAgentClientID(t *testing.T) {
	cases := []struct {
		in       string
		wantOrg  string
		wantUUID string
		wantOK   bool
	}{
		{"agent:org-a:abc", "org-a", "abc", true},
		// The seeded system clients must never be given a tuple — they belong to
		// no org, and an org relation would be a fabricated grant.
		{"armornet-bff", "", "", false},
		{"armornet-cli", "", "", false},
		// Malformed shapes: too few / too many segments, empty halves.
		{"agent:org-a", "", "", false},
		{"agent:org-a:abc:extra", "", "", false},
		{"agent::abc", "", "", false},
		{"agent:org-a:", "", "", false},
		{"notagent:org-a:abc", "", "", false},
		{"", "", "", false},
	}
	for _, tc := range cases {
		org, id, ok := ParseAgentClientID(tc.in)
		if ok != tc.wantOK || org != tc.wantOrg || id != tc.wantUUID {
			t.Errorf("ParseAgentClientID(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.in, org, id, ok, tc.wantOrg, tc.wantUUID, tc.wantOK)
		}
	}
}

func TestAgentOfOrg(t *testing.T) {
	id := NewAgentClientID("org-a", "abc")
	if !AgentOfOrg(id, "org-a") {
		t.Errorf("%s is not of org-a", id)
	}
	// A prefix match would let org "org" claim "org-a"'s agents, or an extra
	// segment smuggle a second org in.
	for _, other := range []string{"org", "org-a:abc", ""} {
		if AgentOfOrg(id, other) {
			t.Errorf("AgentOfOrg(%q, %q) = true", id, other)
		}
	}
	if AgentOfOrg("agent:org-a:abc:extra", "org-a") {
		t.Error("a four-segment id counted as org-a's")
	}
}

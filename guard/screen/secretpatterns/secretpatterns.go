// Package secretpatterns is the one list of credential and identity shapes that
// both ends of an agent conversation look for: the browser's redaction module
// (TinyGo, cmd/agentkitwasm) and the language agent, plus safestr's screening.
// One list is what keeps the two ends detecting exactly the same classes; a copy
// per consumer would drift the first time someone added a provider.
//
// Stdlib only: this package is compiled into the browser module.
package secretpatterns

import "regexp"

// Pattern is one detectable class.
type Pattern struct {
	// Class names what was found; it becomes the placeholder `[REDACTED:<class>]`.
	Class string
	// Identity marks a pattern that finds a person rather than a credential. An org
	// that allows identities to reach its agent skips these; secrets are never skipped.
	Identity bool
	Re       *regexp.Regexp
}

// Secrets are high-confidence, low-false-positive credential shapes.
var Secrets = []Pattern{
	{Class: "aws-key", Re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{Class: "github-token", Re: regexp.MustCompile(`ghp_[0-9A-Za-z]{36}`)},
	{Class: "github-token", Re: regexp.MustCompile(`github_pat_[0-9A-Za-z_]{22,}`)},
	{Class: "slack-token", Re: regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`)},
	{Class: "secret-key", Re: regexp.MustCompile(`sk-[0-9A-Za-z]{20,}`)},
	{Class: "private-key", Re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{Class: "credential", Re: regexp.MustCompile(`(?i)(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?[0-9A-Za-z\-_]{16,}`)},
}

// Identities find people. Deliberately narrow: a phone number needs a leading +
// or a separator-rich shape, so version strings and counts are not swept up.
var Identities = []Pattern{
	{Class: "email", Identity: true, Re: regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)},
	{Class: "phone", Identity: true, Re: regexp.MustCompile(`\+[0-9][0-9 ().-]{7,}[0-9]`)},
}

// For returns the patterns to apply: every secret, and identities only when they
// are not allowed through.
func For(allowIdentities bool) []Pattern {
	if allowIdentities {
		return Secrets
	}
	return append(append([]Pattern{}, Secrets...), Identities...)
}

// Redact rewrites every match in s to `[REDACTED:<class>]` and counts them per class.
func Redact(s string, patterns []Pattern, counts map[string]int) string {
	for _, p := range patterns {
		s = p.Re.ReplaceAllStringFunc(s, func(string) string {
			if counts != nil {
				counts[p.Class]++
			}
			return "[REDACTED:" + p.Class + "]"
		})
	}
	return s
}

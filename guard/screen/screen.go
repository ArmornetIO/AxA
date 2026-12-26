// Package screen defines the shared content-screening vocabulary used to detect
// risky content (prompt injection, invisible-char attacks, leaked secrets) in
// untrusted text and code.
//
// Detection is separated from decision: a Rule is a pure detector that locates
// issues as Findings but never mutates content; a Policy maps Findings to Actions
// and New applies them.
//
// SafeString is free text that has passed that screening. Its raw value is
// unexported and can only be produced by New, which runs a screening Policy —
// there is no struct-literal back door, so "this text was screened" is enforced
// by the compiler, not by convention. Any untrusted free text (an LLM
// completion, a peer agent's message, user input) crosses into the typed-safe
// domain here and nowhere else.
package screen

// Severity is an ordered measure of how bad a Finding is. The ordering matters:
// a Policy compares against thresholds (e.g. "reject at >= SevCritical"). The
// numeric Score on a Finding carries a detector's native confidence when it has
// one; Severity is the coarse, comparable band.
type Severity int

const (
	SevInfo Severity = iota
	SevLow
	SevMedium
	SevHigh
	SevCritical
)

func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "info"
	case SevLow:
		return "low"
	case SevMedium:
		return "medium"
	case SevHigh:
		return "high"
	case SevCritical:
		return "critical"
	default:
		return "unknown"
	}
}

// Action is the decision a consumer makes about a Finding. Detection stays
// separate from decision, so Action is never chosen by a Rule.
type Action int

const (
	Keep   Action = iota // informational; leave the content as-is
	Strip                // recoverable; remove the offending span
	Reject               // unrecoverable; fail the whole input
)

// Kind classifies the content so a Rule can read it correctly.
type Kind int

const (
	Prose Kind = iota
	Code
)

// Input is the content handed to a Rule, plus provenance so a rule knows how to
// treat it. Lang is a tokenizer hint ("go", "svelte", "" for raw); Source
// records where the text came from ("llm", "peer", "user").
type Input struct {
	Text   string
	Kind   Kind
	Lang   string
	Source string
}

// Finding is a single detected issue, located by byte span within Input.Text.
// A Start of -1 means the finding is not tied to a specific span.
type Finding struct {
	Rule     string   // name of the emitting rule
	Class    string   // rule-specific subtype, e.g. "tag-chars", "secret", "jailbreak"
	Start    int      // byte offset of the span start; -1 if unlocated
	End      int      // byte offset of the span end (exclusive)
	Severity Severity //
	Score    float64  // optional native confidence in [0,1]; 0 when n/a
	Detail   string   // human-readable description
}

// Located reports whether f refers to a concrete byte span that can be stripped.
func (f Finding) Located() bool {
	return f.Start >= 0 && f.End > f.Start
}

// Rule detects one category of risk. It is a pure detector: it inspects Input
// and returns Findings without mutating anything.
type Rule interface {
	// Name identifies the rule; it is copied into each Finding.Rule.
	Name() string
	// Screen inspects in and returns any Findings (nil when clean).
	Screen(in Input) []Finding
}

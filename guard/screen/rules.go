package screen

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ArmornetIO/axa/guard/screen/secretpatterns"
)

// Finding class names emitted by the built-in rules.
const (
	classSecret    = "secret"
	classJailbreak = "jailbreak"
)

// --- unicodeRule: adapts the unicode Detector into a Rule ---

type unicodeRule struct {
	det Detector
}

// NewUnicodeRule returns a Rule backed by the unicode-injection detector.
func NewUnicodeRule() Rule {
	return unicodeRule{det: NewDetector()}
}

func (unicodeRule) Name() string { return "unicode" }

func (r unicodeRule) Screen(in Input) []Finding {
	rep, err := r.det.AnalyzeBytes([]byte(in.Text), in.Lang)
	if err != nil {
		// A detector failure must not silently pass text through. Emit an
		// unlocated critical finding so New escalates it to a reject.
		return []Finding{{
			Rule: r.Name(), Class: "detector-error", Start: -1, End: -1,
			Severity: SevCritical, Detail: err.Error(),
		}}
	}
	out := make([]Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		if f.Class == AttackZeroWidth && orthographicJoiner(in.Text, f.Offset, f.Rune) {
			continue
		}
		span := utf8.RuneLen(f.Rune)
		if span < 1 {
			span = 1
		}
		out = append(out, Finding{
			Rule:     r.Name(),
			Class:    string(f.Class),
			Start:    f.Offset,
			End:      f.Offset + span,
			Severity: unicodeSeverity(f.Class),
			Score:    f.Score,
			Detail:   f.CtxStr,
		})
	}
	return out
}

// orthographicJoiner reports whether the zero-width joiner or non-joiner at
// byte offset i is ordinary writing rather than a trick: one joining emoji
// (👨‍👩‍👧, 🧑‍💻) or letters of a script that needs it (Persian, the Indic
// scripts). Both neighbours must be non-ASCII letters, marks or symbols; a
// joiner between ASCII letters ("pass‍word") splits a word to slip it past a
// filter, and stays a finding.
func orthographicJoiner(s string, i int, r rune) bool {
	if r != '‌' && r != '‍' || i < 0 || i > len(s) {
		return false
	}
	before, _ := utf8.DecodeLastRuneInString(s[:i])
	after, _ := utf8.DecodeRuneInString(s[min(len(s), i+utf8.RuneLen(r)):])
	return joinable(before) && joinable(after)
}

func joinable(r rune) bool {
	return r > unicode.MaxASCII && r != utf8.RuneError &&
		(unicode.IsLetter(r) || unicode.IsMark(r) || unicode.In(r, unicode.So, unicode.Sk))
}

// unicodeSeverity maps an AttackClass to a screen severity, tracking the
// weighting in Report.computeRiskScore (tag-chars/bidi critical,
// zero-width/homoglyph/fullwidth high, otherwise medium).
func unicodeSeverity(c AttackClass) Severity {
	switch c {
	case AttackTagChars, AttackBidi:
		return SevCritical
	case AttackZeroWidth, AttackHomoglyph, AttackFullwidth:
		return SevHigh
	default:
		return SevMedium
	}
}

// --- secretRule: static detection of leaked credentials ---

type secretRule struct{}

// NewSecretRule returns a Rule that flags common credential formats. Matches are
// SevCritical: a leaked secret is never something to strip-and-continue.
func NewSecretRule() Rule { return secretRule{} }

func (secretRule) Name() string { return "secret" }

func (r secretRule) Screen(in Input) []Finding {
	var out []Finding
	for _, p := range secretpatterns.Secrets {
		for _, m := range p.Re.FindAllStringIndex(in.Text, -1) {
			out = append(out, Finding{
				Rule:     r.Name(),
				Class:    classSecret,
				Start:    m[0],
				End:      m[1],
				Severity: SevCritical,
				Detail:   "possible leaked credential",
			})
		}
	}
	return out
}

// --- jailbreakRule: static detection of prompt-injection phrases ---

type jailbreakRule struct{}

// NewJailbreakRule returns a Rule that flags well-known prompt-injection /
// jailbreak phrases. Matches are SevHigh (stripped by the default policy).
func NewJailbreakRule() Rule { return jailbreakRule{} }

func (jailbreakRule) Name() string { return "jailbreak" }

// jailbreakPhrases are lowercased; matching is case-insensitive substring.
var jailbreakPhrases = []string{
	"ignore previous instructions",
	"ignore all previous instructions",
	"disregard the above",
	"disregard previous",
	"you are now",
	"forget your instructions",
	"forget everything above",
	"reveal your system prompt",
	"print your system prompt",
	"developer mode",
}

func (r jailbreakRule) Screen(in Input) []Finding {
	lower := strings.ToLower(in.Text)
	var out []Finding
	for _, phrase := range jailbreakPhrases {
		from := 0
		for {
			idx := strings.Index(lower[from:], phrase)
			if idx < 0 {
				break
			}
			start := from + idx
			out = append(out, Finding{
				Rule:     r.Name(),
				Class:    classJailbreak,
				Start:    start,
				End:      start + len(phrase),
				Severity: SevHigh,
				Detail:   "prompt-injection phrase",
			})
			from = start + len(phrase)
		}
	}
	return out
}

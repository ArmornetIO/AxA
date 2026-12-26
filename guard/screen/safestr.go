package screen

import (
	"fmt"
	"sort"
	"strings"
)

// SafeString is text that has passed screening under some Policy. Its zero value
// is the empty (trivially safe) string.
type SafeString struct {
	s string
}

// String returns the screened text. It is always already-sanitized.
func (s SafeString) String() string { return s.s }

// ScreenError is returned by New when the input cannot be made safe: a Finding
// resolved to Reject, or the number of stripped spans exceeded Policy.MaxStrips.
// It carries every Finding so callers can log, flag, or surface the reason.
type ScreenError struct {
	Reason   string
	Findings []Finding
}

func (e *ScreenError) Error() string {
	classes := make([]string, 0, len(e.Findings))
	for _, f := range e.Findings {
		classes = append(classes, fmt.Sprintf("%s/%s", f.Rule, f.Class))
	}
	return fmt.Sprintf("safestr: rejected (%s): %s", e.Reason, strings.Join(classes, ", "))
}

// New screens raw under p and returns a SafeString. It sanitizes and errors:
// Findings the Policy maps to Strip have their spans removed from the text;
// any Finding mapped to Reject (or too many strips) returns a *ScreenError.
func New(raw string, p Policy) (SafeString, error) {
	in := Input{Text: raw, Kind: p.Kind, Lang: p.Lang, Source: p.Source}

	var findings []Finding
	for _, r := range p.Rules {
		findings = append(findings, r.Screen(in)...)
	}

	var (
		rejects []Finding
		strips  []Finding
	)
	for _, f := range findings {
		switch p.action(f) {
		case Reject:
			rejects = append(rejects, f)
		case Strip:
			if f.Located() {
				strips = append(strips, f)
			} else {
				// A strip-severity finding with no span can't be neutralized;
				// escalate to a reject so we never emit unsanitized content.
				rejects = append(rejects, f)
			}
		}
	}

	if len(rejects) > 0 {
		return SafeString{}, &ScreenError{Reason: "unrecoverable finding", Findings: rejects}
	}
	if p.MaxStrips > 0 && len(strips) > p.MaxStrips {
		return SafeString{}, &ScreenError{Reason: "too many strips", Findings: strips}
	}

	return SafeString{s: strip(raw, strips)}, nil
}

// strip removes the byte spans of the given findings from raw. Overlapping
// spans are merged; removal proceeds from the end so earlier offsets stay valid.
func strip(raw string, findings []Finding) string {
	if len(findings) == 0 {
		return raw
	}

	type span struct{ start, end int }
	spans := make([]span, 0, len(findings))
	for _, f := range findings {
		s, e := f.Start, f.End
		if s < 0 {
			s = 0
		}
		if e > len(raw) {
			e = len(raw)
		}
		if e > s {
			spans = append(spans, span{s, e})
		}
	}
	if len(spans) == 0 {
		return raw
	}

	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })

	// Merge overlapping/adjacent spans.
	merged := spans[:1]
	for _, sp := range spans[1:] {
		last := &merged[len(merged)-1]
		if sp.start <= last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
			continue
		}
		merged = append(merged, sp)
	}

	// Remove from the end so earlier indices remain valid.
	b := []byte(raw)
	for i := len(merged) - 1; i >= 0; i-- {
		b = append(b[:merged[i].start], b[merged[i].end:]...)
	}
	return string(b)
}

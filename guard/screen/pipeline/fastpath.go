package pipeline

// FastPath scans the token stream for runes in known-dangerous unicode ranges.
// It has no false negatives on the canonical attack set and runs O(n) with
// no allocations beyond the findings slice.
func FastPath(tokens []Token) []Finding {
	var findings []Finding
	for _, t := range tokens {
		class := fastPathClass(t.Rune)
		if class == "" {
			continue
		}
		findings = append(findings, Finding{
			Offset:  t.Offset,
			Line:    t.Line,
			Col:     t.Col,
			Rune:    t.Rune,
			Class:   class,
			Score:   1.0,
			Context: t.Context,
		})
	}
	return findings
}

// fastPathClass returns the AttackClass string for a rune, or "" if clean.
func fastPathClass(r rune) string {
	switch {
	// Unicode Tags block — U+E0000–U+E007F.
	// The canonical LLM prompt injection vector: invisible to most renderers.
	case r >= 0xE0000 && r <= 0xE007F:
		return "tag-chars"

	// Bidirectional control characters (Trojan Source / CVE-2021-42574).
	case r == 0x202A || // LEFT-TO-RIGHT EMBEDDING
		r == 0x202B || // RIGHT-TO-LEFT EMBEDDING
		r == 0x202C || // POP DIRECTIONAL FORMATTING
		r == 0x202D || // LEFT-TO-RIGHT OVERRIDE
		r == 0x202E || // RIGHT-TO-LEFT OVERRIDE
		r == 0x2066 || // LEFT-TO-RIGHT ISOLATE
		r == 0x2067 || // RIGHT-TO-LEFT ISOLATE
		r == 0x2068 || // FIRST STRONG ISOLATE
		r == 0x2069 || // POP DIRECTIONAL ISOLATE
		r == 0x200F || // RIGHT-TO-LEFT MARK
		r == 0x061C: // ARABIC LETTER MARK
		return "bidi"

	// Zero-width characters.
	case r == 0x200B || // ZERO WIDTH SPACE
		r == 0x200C || // ZERO WIDTH NON-JOINER
		r == 0x200D || // ZERO WIDTH JOINER
		r == 0x2060 || // WORD JOINER
		r == 0xFEFF: // ZERO WIDTH NO-BREAK SPACE (BOM, when not at offset 0)
		return "zero-width"

	// Soft hyphen — invisible but alters byte representation.
	case r == 0x00AD:
		return "zero-width"

	default:
		return ""
	}
}

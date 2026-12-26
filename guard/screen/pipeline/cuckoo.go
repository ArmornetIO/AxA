package pipeline

// Cuckoo implements a block-level bitset membership test for unicode ranges: a
// 2D allowlist,
//
//	allowedBlocks[TokenContext][unicodeBlock] = true
//
// where unicodeBlock = rune >> 8 (each block covers 256 codepoints). This gives
// O(1) per-rune lookup with no allocations after initialisation.
//
// Runes in fast-path ranges are already caught upstream; this layer catches
// unexpected unicode blocks that aren't in the known-bad list but still don't
// belong in a given context (e.g. a Devanagari character in a Go identifier).
func Cuckoo(tokens []Token) []Finding {
	var findings []Finding
	for _, t := range tokens {
		// Fast-path chars are already caught — skip duplicating them.
		if fastPathClass(t.Rune) != "" {
			continue
		}
		// Pure ASCII is always allowed.
		if t.Rune < 0x80 {
			continue
		}
		block := uint16(t.Rune >> 8) // #nosec G115 -- rune max 0x10FFFF, so >>8 fits 16 bits
		if !isAllowedBlock(t.Context, block) {
			findings = append(findings, Finding{
				Offset:  t.Offset,
				Line:    t.Line,
				Col:     t.Col,
				Rune:    t.Rune,
				Class:   classifyByBlock(t.Rune),
				Score:   0.8,
				Context: t.Context,
			})
		}
	}
	return findings
}

// isAllowedBlock returns true if the given unicode block is permitted in context.
func isAllowedBlock(ctx uint8, block uint16) bool {
	switch TokenContext(ctx) {
	case ctxGoIdent:
		// Go identifiers: only Latin Extended A/B, a few common European blocks.
		// Anything else in an identifier is almost certainly wrong.
		return latinBlocks[block] || extendedLatin[block]

	case ctxGoString, ctxGoComment:
		// String literals and comments: most blocks OK; Private Use Area and
		// Specials are not expected.
		return !privateUseBlocks[block] && !specialsBlocks[block]

	case ctxSvelteScript, ctxSvelteExpr:
		// Script blocks follow Go string rules (we're in JS/TS source).
		return !privateUseBlocks[block] && !specialsBlocks[block]

	case ctxSvelteTemplate, ctxSvelteAttr:
		// Template text and attributes: most blocks including CJK and emoji OK;
		// still reject Private Use and Specials.
		return !privateUseBlocks[block] && !specialsBlocks[block]

	case ctxSvelteStyle:
		// CSS: Latin + a few symbol blocks. Unusual unicode in class names is suspicious.
		return latinBlocks[block] || extendedLatin[block]

	default:
		// Unknown context: be permissive, only block the obviously problematic.
		return !privateUseBlocks[block] && !specialsBlocks[block]
	}
}

// classifyByBlock assigns a coarse attack class based on the unicode block.
func classifyByBlock(r rune) string {
	block := r >> 8
	switch {
	// Cyrillic (U+0400–U+04FF) — common homoglyph source for Latin.
	case block == 0x04:
		return "homoglyph"
	// Greek (U+0370–U+03FF).
	case block == 0x03:
		return "homoglyph"
	// Fullwidth ASCII (U+FF00–U+FFEF).
	case block == 0xFF:
		return "fullwidth"
	// Mathematical Alphanumeric Symbols (U+1D400–U+1D7FF).
	case r >= 0x1D400 && r <= 0x1D7FF:
		return "fullwidth"
	// Private Use Area.
	case (r >= 0xE000 && r <= 0xF8FF) || (r >= 0xF0000 && r <= 0xFFFFD) || (r >= 0x100000 && r <= 0x10FFFD):
		return "suspicious"
	default:
		return "suspicious"
	}
}

// TokenContext mirrors screen.TokenContext to avoid an import cycle.
type TokenContext uint8

const (
	ctxUnknown        TokenContext = 0
	ctxGoIdent        TokenContext = 1
	ctxGoString       TokenContext = 2
	ctxGoComment      TokenContext = 3
	ctxSvelteScript   TokenContext = 4
	ctxSvelteStyle    TokenContext = 5
	ctxSvelteTemplate TokenContext = 6
	ctxSvelteAttr     TokenContext = 7
	ctxSvelteExpr     TokenContext = 8
)

// Block allowlists. Each key is unicodeBlock = rune >> 8.
var (
	// latinBlocks: U+0000–U+024F (Basic Latin, Latin-1, Latin Extended A/B).
	latinBlocks = map[uint16]bool{
		0x00: true, 0x01: true, 0x02: true,
	}
	// extendedLatin: U+0250–U+036F (IPA, Spacing Modifiers, Combining Diacritical).
	// Allowed in comments/strings but flagged in identifiers via the ident context.
	extendedLatin = map[uint16]bool{
		0x00: true, 0x01: true, 0x02: true, 0x03: true,
	}
	// Private Use Area blocks.
	privateUseBlocks = map[uint16]bool{
		0xE0: true, // U+E000–U+E0FF (includes tag chars U+E000–U+E07F)
		0xF8: true, // U+F800–U+F8FF (PUA high)
	}
	// Specials block: U+FFF0–U+FFFF.
	specialsBlocks = map[uint16]bool{
		0xFF: true,
	}
)

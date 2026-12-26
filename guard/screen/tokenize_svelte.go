package screen

import (
	"regexp"
)

var (
	scriptBlockRe = regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`)
	styleBlockRe  = regexp.MustCompile(`(?is)<style([^>]*)>(.*?)</style>`)
	// Svelte expression blocks: {expr} — naive but sufficient for context detection.
	exprBlockRe = regexp.MustCompile(`\{[^}]*\}`)
	// HTML attribute values: name="value" or name='value'.
	attrValueRe = regexp.MustCompile(`(?i)\b[\w-]+\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	// JS/TS string literals: "...", '...', `...`
	jsStringRe = regexp.MustCompile("\"[^\"\\\\]*(?:\\\\.[^\"\\\\]*)*\"|'[^'\\\\]*(?:\\\\.[^'\\\\]*)*'|`[^`\\\\]*(?:\\\\.[^`\\\\]*)*`")
	// JS/TS line comments and block comments.
	jsLineCommentRe  = regexp.MustCompile(`//[^\n]*`)
	jsBlockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	// JS/TS identifiers.
	jsIdentRe = regexp.MustCompile(`\b[_$\p{L}][_$\p{L}\p{N}]*\b`)
)

// tokenizeSvelte handles .svelte, .ts, and .js files: it splits <script> and
// <style> blocks out by byte range, assigns JS contexts within script and
// CtxSvelteStyle within style, and treats everything else as template text
// except {expr} blocks and attribute values.
func tokenizeSvelte(data []byte, ext string) TokenStream {
	s := string(data)

	// For pure .ts/.js files there is no template or style — treat entire file as script.
	if ext == ".ts" || ext == ".js" {
		return tokenizeJSContent(data, 0, CtxSvelteScript)
	}

	// Build a context map by byte offset.
	offCtx := make([]TokenContext, len(data))
	for i := range offCtx {
		offCtx[i] = CtxSvelteTemplate // default
	}

	// Mark <script> ranges.
	for _, loc := range scriptBlockRe.FindAllStringSubmatchIndex(s, -1) {
		// loc[4], loc[5] is the inner content of the script block.
		if len(loc) >= 6 && loc[4] >= 0 {
			inner := s[loc[4]:loc[5]]
			scriptTokens := tokenizeJSContent([]byte(inner), loc[4], CtxSvelteScript)
			for _, t := range scriptTokens {
				if t.Offset >= 0 && t.Offset < len(offCtx) {
					offCtx[t.Offset] = t.Context
				}
			}
			// Mark the outer tag bytes as unknown (not template).
			for i := loc[0]; i < loc[4]; i++ {
				offCtx[i] = CtxUnknown
			}
			for i := loc[5]; i < loc[1]; i++ {
				offCtx[i] = CtxUnknown
			}
		}
	}

	// Mark <style> ranges.
	for _, loc := range styleBlockRe.FindAllStringSubmatchIndex(s, -1) {
		if len(loc) >= 6 && loc[4] >= 0 {
			for i := loc[0]; i < loc[1]; i++ {
				if i < len(offCtx) {
					offCtx[i] = CtxSvelteStyle
				}
			}
		}
	}

	// Within the template region: mark {expr} blocks and attribute values.
	for _, loc := range exprBlockRe.FindAllStringIndex(s, -1) {
		for i := loc[0]; i < loc[1]; i++ {
			if i < len(offCtx) && offCtx[i] == CtxSvelteTemplate {
				offCtx[i] = CtxSvelteExpr
			}
		}
	}
	for _, loc := range attrValueRe.FindAllStringSubmatchIndex(s, -1) {
		// The actual value is in group 1 (double-quoted) or group 2 (single-quoted).
		for _, pair := range [][2]int{{loc[2], loc[3]}, {loc[4], loc[5]}} {
			if pair[0] < 0 {
				continue
			}
			for i := pair[0]; i < pair[1]; i++ {
				if i < len(offCtx) && offCtx[i] == CtxSvelteTemplate {
					offCtx[i] = CtxSvelteAttr
				}
			}
		}
	}

	// Walk data rune by rune, emitting tokens.
	return buildTokenStream(data, offCtx)
}

// tokenizeJSContent walks JS/TS source (the inner text of a <script> block or a .ts file)
// and assigns fine-grained JS contexts. baseOffset is added to all byte positions so that
// the resulting tokens carry absolute offsets into the original file.
func tokenizeJSContent(data []byte, baseOffset int, defaultCtx TokenContext) TokenStream {
	s := string(data)
	offCtx := make([]TokenContext, len(data))
	for i := range offCtx {
		offCtx[i] = defaultCtx
	}

	// String literals — most important: where injection hides.
	for _, loc := range jsStringRe.FindAllStringIndex(s, -1) {
		for i := loc[0]; i < loc[1]; i++ {
			offCtx[i] = CtxGoString // reuse Go string context (same semantics)
		}
	}
	// Block comments.
	for _, loc := range jsBlockCommentRe.FindAllStringIndex(s, -1) {
		for i := loc[0]; i < loc[1]; i++ {
			offCtx[i] = CtxGoComment
		}
	}
	// Line comments (after block, so block wins on overlap edge).
	for _, loc := range jsLineCommentRe.FindAllStringIndex(s, -1) {
		for i := loc[0]; i < loc[1]; i++ {
			if offCtx[i] == defaultCtx {
				offCtx[i] = CtxGoComment
			}
		}
	}
	// Identifiers — only those not already inside a string/comment.
	for _, loc := range jsIdentRe.FindAllStringIndex(s, -1) {
		for i := loc[0]; i < loc[1]; i++ {
			if offCtx[i] == defaultCtx {
				offCtx[i] = CtxGoIdent
			}
		}
	}

	// Emit tokens with absolute offsets.
	var ts TokenStream
	line, col := 1, 1
	byteOffset := 0
	for _, r := range s {
		ctx := offCtx[byteOffset]
		ts = append(ts, Token{
			Rune:    r,
			Offset:  baseOffset + byteOffset,
			Line:    line,
			Col:     col,
			Context: ctx,
		})
		runeLen := len(string(r))
		byteOffset += runeLen
		if r == '\n' {
			line++
			col = 1
		} else {
			col += runeLen
		}
	}
	return ts
}

// buildTokenStream converts a context-per-byte slice into a TokenStream.
func buildTokenStream(data []byte, offCtx []TokenContext) TokenStream {
	var ts TokenStream
	line, col := 1, 1
	s := string(data)
	byteOffset := 0
	for _, r := range s {
		ctx := CtxUnknown
		if byteOffset < len(offCtx) {
			ctx = offCtx[byteOffset]
		}
		ts = append(ts, Token{
			Rune:    r,
			Offset:  byteOffset,
			Line:    line,
			Col:     col,
			Context: ctx,
		})
		runeLen := len(string(r))
		byteOffset += runeLen
		if r == '\n' {
			line++
			col = 1
		} else {
			col += runeLen
		}
	}
	return ts
}

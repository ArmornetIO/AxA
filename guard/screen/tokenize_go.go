package screen

import (
	"go/scanner"
	"go/token"
)

// tokenizeGo uses go/scanner to produce a TokenStream from Go source.
// Each rune is assigned a TokenContext based on its enclosing token type.
func tokenizeGo(data []byte) TokenStream {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(data))

	var sc scanner.Scanner
	sc.Init(file, data, nil /* no error handler */, scanner.ScanComments)

	// Build a context map: byte offset → TokenContext.
	// We walk every token and assign context to every rune it spans.
	offCtx := make(map[int]TokenContext, len(data))

	for {
		pos, tok, lit := sc.Scan()
		if tok == token.EOF {
			break
		}

		byteOffset := fset.Position(pos).Offset

		var ctx TokenContext
		switch {
		case tok == token.COMMENT:
			ctx = CtxGoComment
		case tok == token.STRING || tok == token.CHAR:
			ctx = CtxGoString
		case tok == token.IDENT:
			ctx = CtxGoIdent
		case tok.IsKeyword():
			// Keywords are pure ASCII — any unicode here is critical.
			// We use CtxGoIdent so the Bayesian prior treats them similarly.
			ctx = CtxGoIdent
		default:
			continue // operators, punctuation — skip
		}

		// Assign context to each byte offset spanned by this token's literal.
		if lit == "" {
			lit = tok.String()
		}
		for i := range lit {
			offCtx[byteOffset+i] = ctx
		}
	}

	// Walk data rune by rune, emitting tokens with resolved contexts.
	var ts TokenStream
	line, col := 1, 1
	s := string(data)
	byteOffset := 0

	for _, r := range s {
		ctx, ok := offCtx[byteOffset]
		if !ok {
			ctx = CtxUnknown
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

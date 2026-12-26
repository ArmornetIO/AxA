package screen

// TokenContext classifies the role a character plays in its source file.
// The Bayesian scorer maintains separate frequency priors per context, since
// a Cyrillic rune in a Go identifier is far more suspicious than the same
// rune in a Svelte template rendering i18n text.
type TokenContext uint8

const (
	CtxUnknown TokenContext = iota

	// Go contexts — derived from go/scanner token types.
	CtxGoIdent   // identifiers: overwhelmingly ASCII in practice
	CtxGoString  // string/rune literals
	CtxGoComment // doc and line comments

	// Svelte/TS contexts — derived from section split + regex token walk.
	CtxSvelteScript   // inside <script> block
	CtxSvelteStyle    // inside <style> block — CSS
	CtxSvelteTemplate // HTML template body (rendered text, i18n OK)
	CtxSvelteAttr     // HTML attribute values
	CtxSvelteExpr     // {expression} blocks inside template
)

func (c TokenContext) String() string {
	switch c {
	case CtxGoIdent:
		return "go:ident"
	case CtxGoString:
		return "go:string"
	case CtxGoComment:
		return "go:comment"
	case CtxSvelteScript:
		return "svelte:script"
	case CtxSvelteStyle:
		return "svelte:style"
	case CtxSvelteTemplate:
		return "svelte:template"
	case CtxSvelteAttr:
		return "svelte:attr"
	case CtxSvelteExpr:
		return "svelte:expr"
	default:
		return "unknown"
	}
}

// Token is a single rune with its source location and semantic context.
type Token struct {
	Rune    rune
	Offset  int // byte offset in original input
	Line    int // 1-based
	Col     int // 1-based, byte column
	Context TokenContext
}

// TokenStream is a flat sequence of tokens produced by a language tokenizer.
type TokenStream []Token

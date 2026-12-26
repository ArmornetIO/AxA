// Package pipeline contains the four detection layers used by the unicode analyser.
// Each layer operates on a TokenStream and emits Findings. Layers are composable
// and independently testable.
package pipeline

// Finding is a raw detection result from a pipeline layer.
// The detector wraps these into screen.UnicodeFinding with method attribution.
type Finding struct {
	Offset  int
	Line    int
	Col     int
	Rune    rune
	Class   string  // maps to screen.AttackClass
	Score   float64 // layer-specific confidence [0,1] or log-probability
	Context uint8   // maps to screen.TokenContext
}

// Token mirrors screen.Token to avoid an import cycle.
type Token struct {
	Rune    rune
	Offset  int
	Line    int
	Col     int
	Context uint8
}

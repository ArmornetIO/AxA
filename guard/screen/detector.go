package screen

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ArmornetIO/axa/guard/screen/pipeline"
	"github.com/ArmornetIO/axa/guard/screen/samples"
)

// Option configures a Detector or Injector.
type Option func(*options)

type options struct {
	bayesianThreshold float64 // log-probability below which a rune is flagged
	skipBayesian      bool
	skipCuckoo        bool
	skipByteAnalysis  bool
}

func defaultOptions() options {
	return options{
		bayesianThreshold: -8.0,
	}
}

// WithBayesianThreshold sets the log-probability threshold for the Bayesian layer.
// Lower values = more permissive. Default: -8.0.
func WithBayesianThreshold(t float64) Option {
	return func(o *options) { o.bayesianThreshold = t }
}

// SkipBayesian disables the Bayesian scoring layer (useful for benchmarking).
func SkipBayesian() Option { return func(o *options) { o.skipBayesian = true } }

// SkipCuckoo disables the cuckoo/bitset layer.
func SkipCuckoo() Option { return func(o *options) { o.skipCuckoo = true } }

// SkipByteAnalysis disables the byte-analysis layer.
func SkipByteAnalysis() Option { return func(o *options) { o.skipByteAnalysis = true } }

// Detector analyses file content for unicode injection.
type Detector interface {
	AnalyzeFile(f *os.File, opts ...Option) (*Report, error)
	Analyze(r io.Reader, hint string, opts ...Option) (*Report, error)
	AnalyzeBytes(b []byte, hint string, opts ...Option) (*Report, error)
}

// hint is a filename or extension used to select the tokenizer.
// An empty hint falls back to raw byte tokenization.

type detector struct {
	priors samples.Priors
}

// NewDetector returns a Detector using the embedded sample-set priors.
func NewDetector() Detector {
	return &detector{priors: samples.Embedded()}
}

// NewDetectorWithPriors returns a Detector using custom priors (for testing).
func NewDetectorWithPriors(p samples.Priors) Detector {
	return &detector{priors: p}
}

func (d *detector) AnalyzeFile(f *os.File, opts ...Option) (*Report, error) {
	return d.Analyze(f, f.Name(), opts...)
}

func (d *detector) AnalyzeBytes(b []byte, hint string, opts ...Option) (*Report, error) {
	return d.Analyze(bytes.NewReader(b), hint, opts...)
}

func (d *detector) Analyze(r io.Reader, hint string, opts ...Option) (*Report, error) {
	o := defaultOptions()
	for _, opt := range opts {
		opt(&o)
	}

	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	tokens := Tokenize(data, hint)

	report := &Report{}
	report.Stats = AnalysisStats{
		ByteLen:    len(data),
		RuneLen:    len([]rune(string(data))),
		TokenCount: len(tokens),
	}
	for _, t := range tokens {
		if len(string(t.Rune)) > 1 {
			report.Stats.MultiByteCnt++
		}
	}

	// Convert to pipeline tokens (avoids import cycle between unicodeanalysis and pipeline).
	ptokens := toPipelineTokens(tokens)

	// Layer 1: fast path — known-bad codepoint ranges.
	for _, f := range pipeline.FastPath(ptokens) {
		report.addFinding(UnicodeFinding{
			Offset:  f.Offset,
			Line:    f.Line,
			Col:     f.Col,
			Rune:    f.Rune,
			Class:   AttackClass(f.Class),
			Method:  MethodFastPath,
			Score:   1.0,
			Context: TokenContext(f.Context),
		})
	}

	// Layer 2: cuckoo/bitset — unexpected unicode block for context.
	if !o.skipCuckoo {
		for _, f := range pipeline.Cuckoo(ptokens) {
			report.addFinding(UnicodeFinding{
				Offset:  f.Offset,
				Line:    f.Line,
				Col:     f.Col,
				Rune:    f.Rune,
				Class:   AttackClass(f.Class),
				Method:  MethodCuckoo,
				Score:   f.Score,
				Context: TokenContext(f.Context),
			})
		}
	}

	// Layer 3: Bayesian scoring — P(rune | context).
	if !o.skipBayesian {
		for _, f := range pipeline.Bayesian(ptokens, map[uint8]map[rune]int(d.priors.Table()), o.bayesianThreshold) {
			report.addFinding(UnicodeFinding{
				Offset:  f.Offset,
				Line:    f.Line,
				Col:     f.Col,
				Rune:    f.Rune,
				Class:   AttackClass(f.Class),
				Method:  MethodBayesian,
				Score:   f.Score,
				Context: TokenContext(f.Context),
			})
		}
	}

	// Layer 4: byte analysis — rune/byte delta checks.
	if !o.skipByteAnalysis {
		for _, f := range pipeline.ByteAnalysis(data, ptokens) {
			report.addFinding(UnicodeFinding{
				Offset:  f.Offset,
				Line:    f.Line,
				Col:     f.Col,
				Rune:    f.Rune,
				Class:   AttackClass(f.Class),
				Method:  MethodByteAnalysis,
				Score:   f.Score,
				Context: TokenContext(f.Context),
			})
		}
	}

	report.dedup()
	report.computeRiskScore()
	return report, nil
}

// dedup removes duplicate findings at the same offset reported by multiple layers,
// keeping the one from the highest-priority method.
func (r *Report) dedup() {
	priority := map[DetectionMethod]int{
		MethodFastPath:     0,
		MethodCuckoo:       1,
		MethodBayesian:     2,
		MethodByteAnalysis: 3,
	}
	seen := map[int]int{} // offset → index in r.Findings of kept finding
	kept := make([]UnicodeFinding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if idx, exists := seen[f.Offset]; exists {
			if priority[f.Method] < priority[kept[idx].Method] {
				kept[idx] = f
			}
			continue
		}
		seen[f.Offset] = len(kept)
		kept = append(kept, f)
	}
	r.Findings = kept
}

// Tokenize selects the right tokenizer based on the file hint.
func Tokenize(data []byte, hint string) TokenStream {
	ext := strings.ToLower(filepath.Ext(hint))
	switch ext {
	case ".go":
		return tokenizeGo(data)
	case ".svelte", ".ts", ".js":
		return tokenizeSvelte(data, ext)
	default:
		return tokenizeRaw(data)
	}
}

// toPipelineTokens converts a TokenStream to the pipeline package's Token type,
// avoiding an import cycle between unicodeanalysis and pipeline.
func toPipelineTokens(ts TokenStream) []pipeline.Token {
	out := make([]pipeline.Token, len(ts))
	for i, t := range ts {
		out[i] = pipeline.Token{
			Rune:    t.Rune,
			Offset:  t.Offset,
			Line:    t.Line,
			Col:     t.Col,
			Context: uint8(t.Context),
		}
	}
	return out
}

// tokenizeRaw is the no-context fallback: every rune gets CtxUnknown.
func tokenizeRaw(data []byte) TokenStream {
	var ts TokenStream
	line, col := 1, 1
	for i, r := range string(data) {
		ts = append(ts, Token{
			Rune:    r,
			Offset:  i,
			Line:    line,
			Col:     col,
			Context: CtxUnknown,
		})
		if r == '\n' {
			line++
			col = 1
		} else {
			col += len(string(r))
		}
	}
	return ts
}

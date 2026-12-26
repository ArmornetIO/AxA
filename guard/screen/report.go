package screen

import (
	"encoding/json"
	"fmt"
	"strings"
)

// AttackClass categorises the unicode injection technique detected.
type AttackClass string

const (
	AttackTagChars   AttackClass = "tag-chars"  // U+E0000–U+E007F: invisible LLM prompt injection
	AttackBidi       AttackClass = "bidi"       // bidirectional control chars (Trojan Source)
	AttackZeroWidth  AttackClass = "zero-width" // zero-width spaces/joiners/non-joiners
	AttackHomoglyph  AttackClass = "homoglyph"  // visually similar chars from other scripts
	AttackFullwidth  AttackClass = "fullwidth"  // fullwidth/mathematical ASCII lookalikes
	AttackSuspicious AttackClass = "suspicious" // generic: caught by cuckoo or Bayesian but unclassified
)

// DetectionMethod records which pipeline layer produced a finding.
type DetectionMethod string

const (
	MethodFastPath     DetectionMethod = "fast-path"
	MethodCuckoo       DetectionMethod = "cuckoo"
	MethodBayesian     DetectionMethod = "bayesian"
	MethodByteAnalysis DetectionMethod = "byte-analysis"
)

// UnicodeFinding is a single detected anomaly at a specific source location.
type UnicodeFinding struct {
	Offset  int             `json:"offset"`
	Line    int             `json:"line"`
	Col     int             `json:"col"`
	Rune    rune            `json:"rune"`
	Class   AttackClass     `json:"class"`
	Method  DetectionMethod `json:"method"`
	Score   float64         `json:"score,omitempty"` // method-specific confidence [0,1] or log-prob
	Context TokenContext    `json:"-"`
	CtxStr  string          `json:"context"`
}

// AnalysisStats summarises the byte/rune structure of the analysed content.
type AnalysisStats struct {
	ByteLen      int `json:"byte_len"`
	RuneLen      int `json:"rune_len"`
	MultiByteCnt int `json:"multi_byte_count"`
	TokenCount   int `json:"token_count"`
}

// Report is the top-level result returned by the Detector.
type Report struct {
	RiskScore float64          `json:"risk_score"` // [0,1] aggregate
	Findings  []UnicodeFinding `json:"findings"`
	Stats     AnalysisStats    `json:"stats"`
}

func (r *Report) addFinding(f UnicodeFinding) {
	f.CtxStr = f.Context.String()
	r.Findings = append(r.Findings, f)
}

// Format returns a human-readable summary for CLI / tool response use.
func (r *Report) Format() string {
	if len(r.Findings) == 0 {
		return fmt.Sprintf("clean — risk %.2f, %d tokens analysed", r.RiskScore, r.Stats.TokenCount)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "risk %.2f — %d finding(s):\n", r.RiskScore, len(r.Findings))
	for i, f := range r.Findings {
		fmt.Fprintf(&sb, "  [%d] line %d col %d  U+%04X  class=%-12s method=%-14s ctx=%s\n",
			i+1, f.Line, f.Col, f.Rune, f.Class, f.Method, f.CtxStr)
	}
	return sb.String()
}

// JSON returns the report as indented JSON.
func (r *Report) JSON() string {
	b, _ := json.MarshalIndent(r, "", "  ")
	return string(b)
}

// computeRiskScore sets RiskScore based on finding count and classes.
// Tag chars and bidi are critical (weight 1.0); others are high (0.7).
func (r *Report) computeRiskScore() {
	if len(r.Findings) == 0 {
		r.RiskScore = 0
		return
	}
	var sum float64
	for _, f := range r.Findings {
		switch f.Class {
		case AttackTagChars, AttackBidi:
			sum += 1.0
		case AttackZeroWidth, AttackHomoglyph, AttackFullwidth:
			sum += 0.7
		default:
			sum += 0.4
		}
	}
	score := sum / (sum + 5.0) // logistic-style normalisation
	if score > 1.0 {
		score = 1.0
	}
	r.RiskScore = score
}

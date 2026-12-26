package pipeline

import "math"

// Bayesian flags runes whose log-probability P(rune | context) falls below
// threshold. It only evaluates non-ASCII runes (ASCII is handled by the cuckoo
// layer for speed).
//
// table is map[uint8]map[rune]int (context → rune → count); the raw map type
// is used here to avoid a named-type mismatch with samples.FrequencyTable.
func Bayesian(tokens []Token, table map[uint8]map[rune]int, threshold float64) []Finding {
	// Pre-compute total counts per context for normalisation.
	totals := make(map[uint8]int, len(table))
	for ctx, freq := range table {
		for _, count := range freq {
			totals[ctx] += count
		}
	}

	var findings []Finding
	for _, t := range tokens {
		if t.Rune < 0x80 {
			continue // ASCII is expected everywhere; skip for performance.
		}
		if fastPathClass(t.Rune) != "" {
			continue // already caught upstream
		}

		logProb := logProbability(t.Rune, t.Context, table, totals)
		if logProb < threshold {
			findings = append(findings, Finding{
				Offset:  t.Offset,
				Line:    t.Line,
				Col:     t.Col,
				Rune:    t.Rune,
				Class:   classifyByBlock(t.Rune),
				Score:   logProb,
				Context: t.Context,
			})
		}
	}
	return findings
}

// logProbability returns log P(rune | context) using Laplace smoothing.
// An unseen rune in a context gets a smoothed near-zero probability.
func logProbability(r rune, ctx uint8, table map[uint8]map[rune]int, totals map[uint8]int) float64 {
	ctxFreq, hasCtx := table[ctx]
	total := totals[ctx]

	const smoothing = 1 // Laplace add-1
	vocab := 0
	if hasCtx {
		vocab = len(ctxFreq)
	}
	if vocab == 0 {
		vocab = 1
	}

	count := 0
	if hasCtx {
		count = ctxFreq[r]
	}

	// P(r | ctx) = (count + smoothing) / (total + smoothing * vocab)
	p := float64(count+smoothing) / float64(total+smoothing*vocab)
	return math.Log(p)
}

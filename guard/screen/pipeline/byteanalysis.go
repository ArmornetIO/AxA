package pipeline

import "bytes"

// ByteAnalysis detects multi-byte unicode characters by comparing the byte
// length of each line against its rune count: byteLen > runeLen means the line
// contains multi-byte characters, and the offending tokens are then pinpointed.
//
// This layer catches characters that evade fast-path and cuckoo (e.g. a novel
// PUA codepoint not yet in the blocklist), since any non-ASCII UTF-8 rune
// occupies more bytes than its single rune count implies.
func ByteAnalysis(data []byte, tokens []Token) []Finding {
	var findings []Finding

	// Index tokens by offset for quick lookup.
	byOffset := make(map[int]Token, len(tokens))
	for _, t := range tokens {
		byOffset[t.Offset] = t
	}

	// Walk line by line.
	lines := bytes.Split(data, []byte("\n"))
	lineByteOffset := 0
	for lineNum, line := range lines {
		runeLen := len([]rune(string(line)))
		byteLen := len(line)

		if byteLen > runeLen {
			// This line contains multi-byte characters. Find which token offsets
			// in this line are non-ASCII.
			lineEnd := lineByteOffset + byteLen
			for off := lineByteOffset; off < lineEnd; {
				t, ok := byOffset[off]
				if !ok {
					off++
					continue
				}
				runeBytes := len(string(t.Rune))
				if runeBytes > 1 && fastPathClass(t.Rune) == "" {
					// Only report if not already caught by fast-path.
					findings = append(findings, Finding{
						Offset:  t.Offset,
						Line:    lineNum + 1,
						Col:     t.Col,
						Rune:    t.Rune,
						Class:   classifyByBlock(t.Rune),
						Score:   float64(runeBytes-1) / 3.0, // 2-byte→0.33, 3-byte→0.67, 4-byte→1.0
						Context: t.Context,
					})
				}
				off += runeBytes
			}
		}

		lineByteOffset += byteLen + 1 // +1 for the newline
	}
	return findings
}

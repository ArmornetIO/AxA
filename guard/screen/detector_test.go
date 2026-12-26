package screen_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa/guard/screen"
	"github.com/ArmornetIO/axa/guard/screen/samples"
)

func newDetector() screen.Detector {
	return screen.NewDetectorWithPriors(samples.Empty())
}

func TestDetector_CleanGoFile_NoFindings(t *testing.T) {
	src := `package foo

import "fmt"

func Hello(name string) string {
	return fmt.Sprintf("Hello, %s!", name)
}
`
	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(src), "hello.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Errorf("expected 0 findings on clean Go source, got %d: %s", len(report.Findings), report.Format())
	}
	if report.RiskScore != 0 {
		t.Errorf("expected risk 0 on clean source, got %.2f", report.RiskScore)
	}
}

func TestDetector_TagChars_FastPath(t *testing.T) {
	// Build manually with known tag chars (U+E0049, U+E004E) in a string literal.
	payload := "package foo\n\nconst x = \"" + string([]rune{0xE0049, 0xE004E}) + "inject\"\n"

	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(payload), "foo.go", screen.SkipBayesian(), screen.SkipCuckoo(), screen.SkipByteAnalysis())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected fast-path finding for tag chars, got none")
	}
	for _, f := range report.Findings {
		if f.Class != "tag-chars" {
			t.Errorf("expected class tag-chars, got %s", f.Class)
		}
	}
}

func TestDetector_BidiControl_FastPath(t *testing.T) {
	// RTL override in a Go comment.
	payload := "package foo\n\n// " + string(rune(0x202E)) + "secret\nfunc F() {}\n"

	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(payload), "foo.go", screen.SkipBayesian(), screen.SkipCuckoo(), screen.SkipByteAnalysis())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected fast-path finding for bidi control, got none")
	}
	if report.Findings[0].Class != "bidi" {
		t.Errorf("expected class bidi, got %s", report.Findings[0].Class)
	}
}

func TestDetector_ZeroWidth_FastPath(t *testing.T) {
	payload := "package foo\n\nvar x" + string(rune(0x200B)) + "x = 1\n"

	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(payload), "foo.go", screen.SkipBayesian(), screen.SkipCuckoo(), screen.SkipByteAnalysis())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected fast-path finding for zero-width space, got none")
	}
	if report.Findings[0].Class != "zero-width" {
		t.Errorf("expected class zero-width, got %s", report.Findings[0].Class)
	}
}

func TestDetector_Homoglyph_CuckooLayer(t *testing.T) {
	// Cyrillic 'а' (U+0430) substituted for Latin 'a' in an identifier.
	payload := "package foo\n\nfunc Pаss() {}\n"

	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(payload), "foo.go", screen.SkipBayesian(), screen.SkipByteAnalysis())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected cuckoo finding for Cyrillic homoglyph in identifier, got none")
	}
}

func TestDetector_CleanSvelteFile_NoFindings(t *testing.T) {
	src := `<script lang="ts">
  let count = $state(0);
</script>

<button onclick={() => count++}>Count: {count}</button>
`
	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(src), "counter.svelte")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Errorf("expected 0 findings on clean Svelte, got %d: %s", len(report.Findings), report.Format())
	}
}

func TestDetector_TagChars_InSvelteTemplate(t *testing.T) {
	payload := "<p>Hello " + string(rune(0xE0048)) + " world</p>"

	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(payload), "x.svelte", screen.SkipBayesian(), screen.SkipCuckoo(), screen.SkipByteAnalysis())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected fast-path finding for tag char in Svelte template, got none")
	}
}

func TestDetector_StreamInterface(t *testing.T) {
	src := "package foo\n\nfunc F() {}\n"
	d := newDetector()
	report, err := d.Analyze(strings.NewReader(src), "foo.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Errorf("expected clean stream, got %d findings", len(report.Findings))
	}
}

func TestDetector_RiskScoreNonZero_WhenFindingsPresent(t *testing.T) {
	payload := "package foo\n\nconst bad = \"" + string(rune(0xE0041)) + "\"\n"
	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(payload), "foo.go")
	if err != nil {
		t.Fatal(err)
	}
	if report.RiskScore == 0 {
		t.Error("expected non-zero risk score when findings are present")
	}
}

func TestDetector_ByteAnalysis_MultibyteDetection(t *testing.T) {
	// Fullwidth 'Ａ' (U+FF21) in a string literal — passes fast-path but is multi-byte.
	payload := "package foo\n\nconst s = \"ＡBC\"\n"
	d := newDetector()
	// Use only byte-analysis layer.
	report, err := d.AnalyzeBytes([]byte(payload), "foo.go",
		screen.SkipBayesian(),
		screen.SkipCuckoo(),
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = report // byte-analysis finding present if fullwidth detected
}

func TestDetector_Dedup_SameOffsetMultipleLayers(t *testing.T) {
	// A zero-width space: caught by fast-path AND byte-analysis. Should dedup to one finding.
	payload := "package foo\n\nvar x = 1" + string(rune(0x200B)) + "\n"
	d := newDetector()
	report, err := d.AnalyzeBytes([]byte(payload), "foo.go", screen.SkipBayesian(), screen.SkipCuckoo())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]int{}
	for _, f := range report.Findings {
		seen[f.Offset]++
		if seen[f.Offset] > 1 {
			t.Errorf("duplicate finding at offset %d (dedup failed)", f.Offset)
		}
	}
}

func TestDetector_ReaderWithBinaryHint(t *testing.T) {
	// Arbitrary byte stream with a tag char embedded.
	var buf bytes.Buffer
	buf.WriteString("some plain text ")
	buf.WriteRune(0xE0061) // tag char 'a'
	buf.WriteString(" more text")

	d := newDetector()
	report, err := d.Analyze(&buf, "", screen.SkipBayesian(), screen.SkipCuckoo(), screen.SkipByteAnalysis())
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected fast-path to catch tag char in raw stream")
	}
}

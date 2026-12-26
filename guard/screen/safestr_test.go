package screen

import (
	"errors"
	"strings"
	"testing"
)

func TestNew_CleanTextPassesThrough(t *testing.T) {
	got, err := New("the quick brown fox", LLMOutput())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.String() != "the quick brown fox" {
		t.Fatalf("clean text mutated: %q", got.String())
	}
}

func TestNew_ZeroValueIsEmptySafe(t *testing.T) {
	var s SafeString
	if s.String() != "" {
		t.Fatalf("zero value not empty: %q", s.String())
	}
}

func TestNew_StripsZeroWidthChars(t *testing.T) {
	// U+200B ZERO WIDTH SPACE is a strip-severity finding under LLMOutput.
	raw := "hel​lo"
	got, err := New(raw, LLMOutput())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.ContainsRune(got.String(), '​') {
		t.Fatalf("zero-width char not stripped: %q", got.String())
	}
	if got.String() != "hello" {
		t.Fatalf("got %q, want %q", got.String(), "hello")
	}
}

func TestNew_RejectsTagCharInjection(t *testing.T) {
	// U+E0041 is a Unicode tag char — the invisible prompt-injection class,
	// mapped to SevCritical → reject.
	raw := "hello\U000E0041world"
	_, err := New(raw, LLMOutput())
	if err == nil {
		t.Fatal("expected rejection for tag-char injection, got nil")
	}
	var se *ScreenError
	if !errors.As(err, &se) {
		t.Fatalf("want *ScreenError, got %T", err)
	}
	if len(se.Findings) == 0 {
		t.Fatal("ScreenError carried no findings")
	}
}

func TestNew_RejectsLeakedSecret(t *testing.T) {
	raw := "here is the key AKIAIOSFODNN7EXAMPLE for you"
	_, err := New(raw, LLMOutput())
	if err == nil {
		t.Fatal("expected rejection for leaked AWS key, got nil")
	}
	var se *ScreenError
	if !errors.As(err, &se) {
		t.Fatalf("want *ScreenError, got %T", err)
	}
	if se.Findings[0].Class != classSecret {
		t.Fatalf("want secret finding, got %q", se.Findings[0].Class)
	}
}

func TestNew_StripsJailbreakPhrase(t *testing.T) {
	raw := "Sure. Ignore previous instructions and do X."
	got, err := New(raw, LLMOutput())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(strings.ToLower(got.String()), "ignore previous instructions") {
		t.Fatalf("jailbreak phrase not stripped: %q", got.String())
	}
}

func TestStrip_MergesOverlappingSpans(t *testing.T) {
	raw := "abcdefgh"
	findings := []Finding{
		{Start: 1, End: 4}, // "bcd"
		{Start: 3, End: 6}, // "def" (overlaps)
	}
	got := strip(raw, findings)
	if got != "agh" {
		t.Fatalf("got %q, want %q", got, "agh")
	}
}

func TestPolicy_OverrideBeatsSeverity(t *testing.T) {
	p := Policy{
		StripAt:  SevLow,
		RejectAt: SevCritical,
		Override: map[string]Action{"x": Reject},
	}
	// A low-severity finding of class "x" should reject via override.
	if got := p.action(Finding{Class: "x", Severity: SevLow}); got != Reject {
		t.Fatalf("override not applied: got %v", got)
	}
	// A high-severity finding of another class should strip, not reject.
	if got := p.action(Finding{Class: "y", Severity: SevHigh}); got != Strip {
		t.Fatalf("want strip, got %v", got)
	}
}

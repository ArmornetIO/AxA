package secretpatterns

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// testdata/samples.txt is the shared fixture: `<class>\t<text containing it>`, or
// `-\t<text that must stay as it is>`. Any consumer of this list can run it.
func TestSamples(t *testing.T) {
	f, err := os.Open("testdata/samples.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		class, text, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("bad fixture line %q", line)
		}
		n++
		counts := map[string]int{}
		got := Redact(text, For(false), counts)
		if class == "-" {
			if got != text {
				t.Errorf("%q changed to %q, want untouched", text, got)
			}
			continue
		}
		if counts[class] == 0 || !strings.Contains(got, "[REDACTED:"+class+"]") {
			t.Errorf("%q → %q, want a [REDACTED:%s]", text, got, class)
		}
	}
	if n == 0 {
		t.Fatal("empty fixture")
	}
}

func TestForSkipsIdentitiesWhenAllowed(t *testing.T) {
	in := "mail tom@acme.io key AKIAABCDEFGHIJKLMNOP"
	got := Redact(in, For(true), nil)
	if !strings.Contains(got, "tom@acme.io") || strings.Contains(got, "AKIA") {
		t.Fatalf("allowed identities: got %q", got)
	}
	got = Redact(in, For(false), nil)
	if strings.Contains(got, "tom@acme.io") {
		t.Fatalf("identities not allowed: got %q", got)
	}
}

package middleware

import (
	"slices"
	"testing"
)

// The expected value is the example in the CSP specification, so this checks
// the format a browser expects and not only that two calls agree.
func TestScriptHashMatchesTheSpecExample(t *testing.T) {
	const want = "'sha256-qznLcsROx4GACP2dm0UCKCzCG+HiZ1guq6ZZDob/Tng='"
	if got := ScriptHash([]byte("alert('Hello, world.');")); got != want {
		t.Errorf("ScriptHash = %s, want %s", got, want)
	}
}

func TestInlineScriptHashes(t *testing.T) {
	a, b := ScriptHash([]byte("a()")), ScriptHash([]byte("b()\n"))
	for _, tc := range []struct {
		name, page string
		want       []string
	}{
		{"plain", `<head><script>a()</script></head>`, []string{a}},
		{"attributes and case", `<SCRIPT type="module" data-x="1>0">a()</SCRIPT >`, []string{a}},
		{"repeated once", `<script>a()</script><script>a()</script>`, []string{a}},
		{"in order", "<script>b()\n</script><script>a()</script>", []string{b, a}},
		{"line endings as the parser sees them", "<script>b()\r\n</script>", []string{b}},
		{"external", `<script src="/x.js"></script><script defer src='/y.js'></script>`, nil},
		{"data-src is not src", `<script data-src="/x.js">a()</script>`, []string{a}},
		{"data blocks", `<script type="application/ld+json">{}</script><script type='application/json'>{}</script>`, nil},
		{"import map runs", `<script type="importmap">a()</script>`, []string{a}},
		{"another element", `<scripty>a()</scripty>`, nil},
		{"none", `<p>hi</p>`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := InlineScriptHashes([]byte(tc.page)); !slices.Equal(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

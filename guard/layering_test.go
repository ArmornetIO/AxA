package guard

import (
	"os/exec"
	"strings"
	"testing"
)

// TestLayering keeps the module standard library only, so any host can embed
// the checks without inheriting a dependency.
func TestLayering(t *testing.T) {
	const self = "github.com/ArmornetIO/axa/guard"
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Deps " "}}`, "./...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		for _, d := range f[1:] {
			first, _, _ := strings.Cut(d, "/")
			if strings.Contains(first, ".") && d != self && !strings.HasPrefix(d, self+"/") {
				t.Errorf("%s depends on %s; the module is standard library only", f[0], d)
			}
		}
	}
}

package axa

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const (
	pkgAuthn  = "github.com/ArmornetIO/axa/authn"
	pkgAuthz  = "github.com/ArmornetIO/axa/authz"
	pkgAccess = "github.com/ArmornetIO/axa/access"
	pkgSecret = "github.com/ArmornetIO/axa/secrets"
)

// goList runs go list over patterns in dir and returns one line per package,
// each "<path> <space-separated field>". A nested module is only visible from
// its own directory.
func goList(t *testing.T, dir, field string, patterns ...string) map[string][]string {
	t.Helper()
	args := append([]string{"list", "-f", "{{.ImportPath}} {{join ." + field + " \" \"}}"}, patterns...)
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v", strings.Join(args, " "), err)
	}
	pkgs := map[string][]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(line)
		pkgs[f[0]] = f[1:]
	}
	return pkgs
}

func within(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

// TestLayering keeps authn and authz leaves that only access composes; a leaf
// importing up is what would stop authz shipping on its own.
func TestLayering(t *testing.T) {
	for leaf, banned := range map[string][]string{
		pkgAuthn + "/...": {pkgAuthz, pkgAccess},
		pkgAuthz + "/...": {pkgAuthn, pkgAccess},
	} {
		for pkg, deps := range goList(t, ".", "Deps", leaf) {
			for _, d := range deps {
				for _, b := range banned {
					if within(d, b) {
						t.Errorf("%s depends on %s; authn and authz are leaves and only access composes them", pkg, d)
					}
				}
			}
		}
	}

	for pkg, imports := range goList(t, ".", "Imports", "./...") {
		both := slices.ContainsFunc(imports, func(i string) bool { return within(i, pkgAuthn) }) &&
			slices.ContainsFunc(imports, func(i string) bool { return within(i, pkgAuthz) })
		if both && pkg != pkgAccess {
			t.Errorf("%s imports both authn and authz; access is the only composition point", pkg)
		}
	}
}

// standard is go/build's rule: a standard package's first element has no dot.
func standard(p string) bool {
	first, _, _ := strings.Cut(p, "/")
	return !strings.Contains(first, ".")
}

// TestMiddlewareIsStandardLibrary keeps axa/middleware importable by a static
// file server (showcase/compose) that must not link the broker.
func TestMiddlewareIsStandardLibrary(t *testing.T) {
	for pkg, deps := range goList(t, "middleware", "Deps", "./...") {
		for _, d := range deps {
			if !standard(d) {
				t.Errorf("%s depends on %s; middleware is standard library only", pkg, d)
			}
		}
	}
}

// TestSecretsLayering keeps the secrets core standard-library only, so a host
// links a cloud SDK or client-go only through the module it chose, and keeps
// every secrets module free of the broker's authn, authz and access.
func TestSecretsLayering(t *testing.T) {
	for _, dir := range []string{"secrets", "secrets/gcp", "secrets/rotation/kube"} {
		for pkg, deps := range goList(t, dir, "Deps", "./...") {
			for _, d := range deps {
				for _, b := range []string{pkgAuthn, pkgAuthz, pkgAccess} {
					if within(d, b) {
						t.Errorf("%s depends on %s; secrets stands apart from the identity broker", pkg, d)
					}
				}
				core := dir == "secrets"
				if core && !standard(d) && !within(d, pkgSecret) {
					t.Errorf("%s depends on %s; the secrets core is standard library only", pkg, d)
				}
			}
		}
	}
}

package mldsa

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deadpoets/secmem/secmem-crypto/internal/forks"
)

// TestUpstreamIdentity_KeyExpansion makes doc.go's provenance claim
// checkable: every function copied verbatim, and the zetas table, is still
// text-identical to the toolchain's own. Skips, not fails, when the
// toolchain's source tree is unavailable. That the modified expandInto still
// computes what upstream does is secmem-crypto's
// TestMLDSAExpansion_MatchesStandardLibrary.
func TestUpstreamIdentity_KeyExpansion(t *testing.T) {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skipf("go env GOROOT: %v", err)
	}
	dir := filepath.Join(strings.TrimSpace(string(out)), "src", "crypto", "internal", "fips140", "mldsa")
	for _, f := range []struct {
		ours, theirs string
		funcs        []string
	}{
		{"field.go", "field.go", []string{
			"fieldToMontgomery",
			"fieldSubToMontgomery",
			"fieldFromMontgomery",
			"fieldReduceOnce",
			"fieldAdd",
			"fieldSub",
			"fieldMontgomeryMul",
			"fieldMontgomeryReduce",
			"fieldMontgomeryMulSub",
			"polyAdd[T ~[n]fieldElement]",
			"ntt",
			"inverseNTT",
			"nttMul",
			"sampleNTT",
			"sampleBoundedPoly",
			"coeffFromHalfByte",
			"power2Round",
		}},
		{"keygen.go", "mldsa.go", []string{
			"pubKeySize",
			"computeMatrixA",
			"computePublicKeyHash",
			"computeT1Hat",
			"pkEncode",
		}},
	} {
		theirs, err := forks.ReadFile(filepath.Join(dir, f.theirs))
		if os.IsNotExist(err) {
			t.Skipf("toolchain source unavailable: %v", err)
		} else if err != nil {
			t.Fatal(err)
		}
		ours, err := forks.ReadFile(f.ours)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range f.funcs {
			a, err := forks.FuncText(ours, name)
			if err != nil {
				t.Fatal(err)
			}
			b, err := forks.FuncText(theirs, name)
			if err != nil {
				t.Errorf("upstream: %v; port the change or update doc.go", err)
				continue
			}
			if a != b {
				t.Errorf("%s differs from the toolchain's; port the change or update doc.go", name)
			}
		}
		if f.ours != "field.go" {
			continue
		}
		const zetas = `^var zetas = [^\n]*$`
		a, err := forks.Block(ours, zetas)
		if err != nil {
			t.Fatal(err)
		}
		if b, err := forks.Block(theirs, zetas); err != nil || a != b {
			t.Errorf("the zetas table differs from the toolchain's (%v)", err)
		}
	}
}

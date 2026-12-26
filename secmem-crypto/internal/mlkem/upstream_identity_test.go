package mlkem

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deadpoets/secmem/secmem-crypto/internal/forks"
)

// TestUpstreamIdentity makes doc.go's provenance claim checkable: every
// function copied verbatim, and the two tables, are still text-identical to
// the toolchain's own. Skips, not fails, when the toolchain's source tree is
// unavailable. That the modified functions still compute what upstream's do
// is secmem-crypto's TestMLKEM_MatchesStandardLibrary.
func TestUpstreamIdentity(t *testing.T) {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skipf("go env GOROOT: %v", err)
	}
	dir := filepath.Join(strings.TrimSpace(string(out)), "src", "crypto", "internal", "fips140", "mlkem")
	for _, f := range []struct {
		file   string
		funcs  []string
		blocks []string
	}{
		{"field.go", []string{
			"fieldReduceOnce",
			"fieldAdd",
			"fieldSub",
			"fieldReduce",
			"fieldMul",
			"fieldMulSub",
			"fieldAddMul",
			"compress",
			"decompress",
			"polyAdd[T ~[n]fieldElement]",
			"polySub[T ~[n]fieldElement]",
			"polyByteEncode[T ~[n]fieldElement]",
			"sliceForAppend",
			"ringCompressAndEncode1",
			"ringDecodeAndDecompress1",
			"ringCompressAndEncode",
			"ringDecodeAndDecompress",
			"ringCompressAndEncode4",
			"ringDecodeAndDecompress4",
			"ringCompressAndEncode10",
			"ringDecodeAndDecompress10",
			"ringCompressAndEncode5",
			"ringDecodeAndDecompress5",
			"ringCompressAndEncode11",
			"ringDecodeAndDecompress11",
			"samplePolyCBD",
			"nttMul",
			"ntt",
			"inverseNTT",
			"sampleNTT",
		}, []string{`^var gammas = [^\n]*$`, `^var zetas = [^\n]*$`}},
		{"mlkem768.go", []string{"pkeEncrypt"}, nil},
		{"mlkem1024.go", []string{"pkeEncrypt1024"}, nil},
	} {
		theirs, err := forks.ReadFile(filepath.Join(dir, f.file))
		if os.IsNotExist(err) {
			t.Skipf("toolchain source unavailable: %v", err)
		} else if err != nil {
			t.Fatal(err)
		}
		ours, err := forks.ReadFile(f.file)
		if err != nil {
			t.Fatal(err)
		}
		check := func(name string, find func(src []byte, name string) (string, error)) {
			a, err := find(ours, name)
			if err != nil {
				t.Fatal(err)
			}
			if b, err := find(theirs, name); err != nil {
				t.Errorf("upstream: %v; port the change or update doc.go", err)
			} else if a != b {
				t.Errorf("%s differs from the toolchain's; port the change or update doc.go", name)
			}
		}
		for _, name := range f.funcs {
			check(name, forks.FuncText)
		}
		for _, re := range f.blocks {
			check(re, forks.Block)
		}
	}
}

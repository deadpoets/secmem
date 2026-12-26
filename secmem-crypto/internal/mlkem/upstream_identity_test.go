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

// TestModifiedFunctions: each function doc.go lists as modified is upstream's
// text with exactly the substitutions below. The tests of what it computes
// cannot tell a constant-time comparison from one that is not; this can.
func TestModifiedFunctions(t *testing.T) {
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Skipf("go env GOROOT: %v", err)
	}
	dir := filepath.Join(strings.TrimSpace(string(out)), "src", "crypto", "internal", "fips140", "mlkem")
	for _, set := range []struct{ file, key, suffix string }{
		{"mlkem768.go", "768", ""},
		{"mlkem1024.go", "1024", "1024"},
	} {
		theirs, err := forks.ReadFile(filepath.Join(dir, set.file))
		if os.IsNotExist(err) {
			t.Skipf("toolchain source unavailable: %v", err)
		} else if err != nil {
			t.Fatal(err)
		}
		ours, err := forks.ReadFile(set.file)
		if err != nil {
			t.Fatal(err)
		}
		for name, subs := range map[string][][2]string{
			"kemKeyGen": {
				{"\tdk.d = *d\n", ""},
				{"\tek := dk.EncapsulationKey().Bytes()\n", "\tvar ekb [EncapsulationKeySize" + set.key + "]byte\n\tek := dk.AppendEncapsulationKey(ekb[:0])\n"},
			},
			"kemDecaps": {
				{"(dk *DecapsulationKey" + set.key + ", c *[CiphertextSize" + set.key + "]byte) (K []byte) {", "(K *[SharedKeySize]byte, dk *DecapsulationKey" + set.key + ", c *[CiphertextSize" + set.key + "]byte) {"},
				{"\tfips140.RecordApproved()\n", "\tvar mb [messageSize]byte\n"},
				{"pkeDecrypt" + set.suffix + "(&dk", "pkeDecrypt" + set.suffix + "(mb[:0], &dk"},
				{"Kout := make([]byte, SharedKeySize)", "Kout := K[:]"},
				{"\treturn Kout\n", ""},
			},
			"pkeDecrypt": {
				{"(dx *", "(b1 []byte, dx *"},
				{"ringCompressAndEncode1(nil, w)", "ringCompressAndEncode1(b1, w)"},
			},
		} {
			if name == "kemDecaps" && set.suffix == "" { // a test hook the 1024 file does not have
				subs = append(subs, [2]string{"\tif testingOnlyRejectionOutcome != nil {\n\t\ttestingOnlyRejectionOutcome(subtle.ConstantTimeCompare(c[:], c1))\n\t}\n\n", ""})
			}
			name += set.suffix
			want, err := forks.FuncText(theirs, name)
			if err != nil {
				t.Errorf("upstream: %v; port the change or update doc.go", err)
				continue
			}
			for _, s := range subs {
				if strings.Count(want, s[0]) != 1 {
					t.Errorf("%s: upstream no longer has %q once; port the change", name, s[0])
				}
				want = strings.Replace(want, s[0], s[1], 1)
			}
			got, err := forks.FuncText(ours, name)
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("%s differs from upstream's by more than the listed substitutions\nours:\n%s\nwant:\n%s", name, got, want)
			}
		}
	}
}

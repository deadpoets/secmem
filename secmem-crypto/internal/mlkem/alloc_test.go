//go:build !race && !asan

package mlkem

import "testing"

// Neither operation may allocate: an allocation here would be a heap copy of
// key material, which is what this package exists to avoid.
func TestNoHeapEscape(t *testing.T) {
	seed := [SeedSize]byte{1, 2, 3}
	ct := [CiphertextSize1024]byte{4, 5, 6}
	var shared [SharedKeySize]byte
	ek := make([]byte, 0, EncapsulationKeySize1024)
	if n := testing.AllocsPerRun(20, func() {
		var dk DecapsulationKey1024
		dk.Expand(&seed)
		dk.AppendEncapsulationKey(ek)
		dk.Decapsulate(&shared, &ct)
	}); n != 0 {
		t.Errorf("%.1f allocs/op, want 0", n)
	}
}

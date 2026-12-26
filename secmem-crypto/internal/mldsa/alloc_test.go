//go:build !race && !asan

package mldsa

import "testing"

// Key expansion must allocate nothing: an allocation here would be a heap
// copy of key material, which is what this package exists to avoid.
func TestNoHeapEscape_ExpandInto(t *testing.T) {
	priv := new(PrivateKey)
	seed := [32]byte{1, 2, 3}
	for _, set := range []int{MLDSA44, MLDSA65, MLDSA87} {
		if n := testing.AllocsPerRun(20, func() { ExpandInto(priv, &seed, set) }); n != 0 {
			t.Errorf("ExpandInto(%d): %.1f allocs/op, want 0", set, n)
		}
	}
}

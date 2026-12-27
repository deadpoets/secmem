//go:build !race && !asan

package mlkem

import "testing"

// No operation may allocate: an allocation here would be a heap copy of key
// material, which is what this package exists to avoid.
func TestNoHeapEscape(t *testing.T) {
	seed := [SeedSize]byte{1, 2, 3}
	var shared [SharedKeySize]byte
	ek := make([]byte, 0, EncapsulationKeySize1024)
	expanded := make([]byte, ExpandedSize1024)
	c768, c1024 := [CiphertextSize768]byte{4, 5, 6}, [CiphertextSize1024]byte{4, 5, 6}
	for name, f := range map[string]func(){
		"ML-KEM-768": func() {
			var dk DecapsulationKey768
			dk.Expand(&seed)
			dk.AppendEncapsulationKey(ek)
			dk.Decapsulate(&shared, &c768)
			dk.MatchesExpanded(expanded[:ExpandedSize768])
		},
		"ML-KEM-1024": func() {
			var dk DecapsulationKey1024
			dk.Expand(&seed)
			dk.AppendEncapsulationKey(ek)
			dk.Decapsulate(&shared, &c1024)
			dk.MatchesExpanded(expanded[:ExpandedSize1024])
		},
	} {
		if n := testing.AllocsPerRun(20, f); n != 0 {
			t.Errorf("%s: %.1f allocs/op, want 0", name, n)
		}
	}
}

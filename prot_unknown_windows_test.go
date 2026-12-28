//go:build windows

package secmem

import "testing"

// TestMprotectSecretMem_RefusesUnknownProtection pins the protection values the
// Windows mapping accepts. An unknown value must be refused: treated as
// PAGE_READWRITE, a mistyped or new value at a call site would make the region
// as permissive as it can be and report success.
func TestMprotectSecretMem_RefusesUnknownProtection(t *testing.T) {
	buf, err := NewEmptyBuffer(32)
	if err != nil {
		t.Skipf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	for _, prot := range []int{2, 4, 5, 7, -1} {
		if err := mprotectSecretMem(buf.region(), prot); err == nil {
			t.Errorf("mprotectSecretMem(prot=%d) = nil, want a refusal", prot)
		}
	}
	for _, prot := range []int{1, 3} {
		if err := mprotectSecretMem(buf.region(), prot); err != nil {
			skipIfLockRefused(t, err)
			t.Errorf("mprotectSecretMem(prot=%d) = %v, want nil", prot, err)
		}
	}
}

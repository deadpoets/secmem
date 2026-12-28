//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"
	"testing"
	"time"
)

// TestMLDSASigner_CopySharesTheSealLock: a copy of the struct is the same key, so
// Seal through it must wait for a Seal or Unseal through the original.
func TestMLDSASigner_CopySharesTheSealLock(t *testing.T) {
	mldsaBudget()
	s, err := GenerateMLDSASigner(mldsa.MLDSA44())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	defer s.Destroy()
	clone := *s
	s.sealMu.Lock()
	sealed := make(chan error, 1)
	go func() { sealed <- clone.Seal() }()
	select {
	case err := <-sealed:
		t.Errorf("Seal through a copy did not wait for the lock (%v)", err)
		sealed <- err
	case <-time.After(50 * time.Millisecond):
	}
	s.sealMu.Unlock()
	if err := <-sealed; err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if !s.seedBuf.IsSealed() || !s.keyBuf.IsSealed() {
		t.Error("Seal through a copy left a buffer of the original open")
	}
}

package secmem

import (
	"errors"
	"testing"
)

// TestErrWipeFailed: both calls that can leave a secret unwiped say so with an
// error that errors.Is recognises, and keep the system's error.
func TestErrWipeFailed(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no secure memory on this platform")
	}
	refused := errors.New("forced: mprotect refused")
	for _, tc := range []struct {
		name string
		wipe func(*SecureBuffer) error
	}{
		{"Destroy", (*SecureBuffer).Destroy},
		{"emergency wipe", func(b *SecureBuffer) error { return emergencyJanitor.wipeInPlace(b.janitorKey) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf, err := NewEmptyBuffer(16)
			if err != nil {
				t.Skipf("NewEmptyBuffer: %v", err)
			}
			defer func() { _ = buf.Destroy() }()

			saved := restoreWriteAccess
			restoreWriteAccess = func(secRegion, int) error { return refused }
			err = tc.wipe(buf)
			restoreWriteAccess = saved

			if !errors.Is(err, ErrWipeFailed) || !errors.Is(err, refused) {
				t.Errorf("got %v, want a match for ErrWipeFailed and for the system's error", err)
			}
			if errors.Is(err, ErrWiped) || errors.Is(err, ErrDestroyed) {
				t.Errorf("%v also matches ErrWiped or ErrDestroyed", err)
			}
		})
	}
}

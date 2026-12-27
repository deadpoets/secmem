package secmemcrypto

// keyseal.go is Seal and Unseal for the keys held in one buffer. MLDSASigner
// holds two and has its own.

import (
	"fmt"

	"github.com/deadpoets/secmem"
)

// sealKey seals the buffer a key is held in; nil stands for a nil or
// zero-value key.
func sealKey(buf *secmem.SecureBuffer) error {
	if buf == nil {
		return fmt.Errorf("secmemcrypto: seal: %w", secmem.ErrDestroyed)
	}
	if err := buf.Seal(); err != nil {
		return fmt.Errorf("secmemcrypto: seal: %w", err)
	}
	return nil
}

// unsealKey reverses sealKey.
func unsealKey(buf *secmem.SecureBuffer) error {
	if buf == nil {
		return fmt.Errorf("secmemcrypto: unseal: %w", secmem.ErrDestroyed)
	}
	if err := buf.Unseal(); err != nil {
		return fmt.Errorf("secmemcrypto: unseal: %w", err)
	}
	return nil
}

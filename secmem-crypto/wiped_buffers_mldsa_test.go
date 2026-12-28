//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"

	"github.com/deadpoets/secmem"
)

//nolint:gochecknoinits // adds the case that needs Go 1.27 to a shared table.
func init() {
	wipedBufferOps["NewMLDSASigner"] = func(b *secmem.SecureBuffer) error {
		_, err := NewMLDSASigner(mldsa.MLDSA87(), b)
		return err
	}
}

//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"

	"github.com/deadpoets/secmem"
)

func GenerateMLDSASigner(params mldsa.Parameters, opts ...Option) (*MLDSASigner, error) {
	return nil, nil
}
func NewMLDSASigner(params mldsa.Parameters, seedBuf *secmem.SecureBuffer, opts ...Option) (*MLDSASigner, error) {
	return nil, nil
}

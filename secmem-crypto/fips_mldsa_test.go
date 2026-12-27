//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"
	"testing"

	"github.com/deadpoets/secmem"
)

func init() {
	fipsGated["NewMLDSASigner"] = func(t *testing.T, opts ...Option) error {
		return fipsWrap(t, 32, func(b *secmem.SecureBuffer) error {
			s, err := NewMLDSASigner(mldsa.MLDSA44(), b, opts...)
			return fipsDone(s.Destroy, err)
		})
	}
	fipsGated["ParsePrivateKey/ML-DSA"] = func(t *testing.T, opts ...Option) error {
		data, _ := mldsaFixture(t, "mldsa44-both")
		s, err := ParsePrivateKey(data, opts...)
		return fipsClose(s, err)
	}
	fipsGated["GenerateMLDSASigner"] = func(_ *testing.T, opts ...Option) error {
		s, err := GenerateMLDSASigner(mldsa.MLDSA44(), opts...)
		return fipsDone(s.Destroy, err)
	}
}

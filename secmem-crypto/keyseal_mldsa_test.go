//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"
	"testing"

	"github.com/deadpoets/secmem"
)

func init() {
	keySealCases = append(keySealCases, keySealCase{
		name: "MLDSASigner", null: (*MLDSASigner)(nil),
		secret: func(t *testing.T) *secmem.SecureBuffer {
			mldsaBudget()
			return sealTestSecret(mldsa.PrivateKeySize)(t)
		},
		build: func(buf *secmem.SecureBuffer) (sealableKey, error) { return NewMLDSASigner(mldsa.MLDSA44(), buf) },
		private: map[string]func(sealableKey) error{
			"Sign": func(k sealableKey) error {
				s := k.(*MLDSASigner)
				sig, err := s.Sign(nil, []byte("message"), nil)
				if err != nil {
					return err
				}
				return mldsa.Verify(s.pub, []byte("message"), sig, nil)
			},
			"WithSeed":     func(k sealableKey) error { return k.(*MLDSASigner).WithSeed(borrowNothing) },
			"MarshalPKCS8": func(k sealableKey) error { return marshalled(k.(*MLDSASigner).MarshalPKCS8PrivateKey()) },
		},
		public: func(k sealableKey) ([]byte, error) { return k.(*MLDSASigner).pub.Bytes(), nil },
		others: func(k sealableKey) []*secmem.SecureBuffer { return []*secmem.SecureBuffer{k.(*MLDSASigner).keyBuf} },
	})
}

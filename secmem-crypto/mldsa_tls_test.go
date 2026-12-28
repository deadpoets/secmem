//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"
	"crypto/tls"
	"testing"
)

func TestTLSKey_MLDSA(t *testing.T) {
	mldsaBudget()
	for _, params := range mldsaAllParams {
		t.Run(params.String(), func(t *testing.T) {
			key, err := GenerateMLDSASigner(params)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			defer key.Destroy()
			if _, ok := key.Public().(*mldsa.PublicKey); !ok {
				t.Errorf("Public() is %T", key.Public())
			}
			cert, pool := tlsCertificate(t, key)
			if err := tlsHandshake(cert, pool, tls.VersionTLS12); err == nil {
				t.Error("a TLS 1.2 handshake succeeded; the Signer documentation says 1.3 only")
			}
			testTLSKey(t, key, tls.VersionTLS13)
		})
	}
}

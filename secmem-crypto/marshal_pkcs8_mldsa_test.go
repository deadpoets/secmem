//go:build go1.27

package secmemcrypto

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/deadpoets/secmem"
)

var _ pkcs8Exporter = (*MLDSASigner)(nil)

func init() {
	extraPKCS8Exports = func(t testing.TB) []pkcs8ExportCase {
		mldsaBudget()
		marshal := func(k pkcs8Exporter, passphrase, salt, iv []byte, iter int) (*secmem.SecureBuffer, error) {
			s := k.(*MLDSASigner)
			return marshalPBES2(s.seedBuf, s.buf, mldsaPKCS8(s.params), passphrase, salt, iv, iter)
		}
		file, _ := mldsaFixture(t, "mldsa44-seed")
		cases := []pkcs8ExportCase{{"ML-DSA-44/openssl", file, openSignerForExport, marshal}}
		for _, params := range mldsaAllParams {
			k, err := mldsa.GenerateKey(params)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKCS8PrivateKey(k)
			if err != nil {
				t.Fatal(err)
			}
			cases = append(cases, pkcs8ExportCase{params.String(), pem.EncodeToMemory(&pem.Block{Type: pkcs8PEMType, Bytes: der}), openSignerForExport, marshal})
		}
		return cases
	}
}

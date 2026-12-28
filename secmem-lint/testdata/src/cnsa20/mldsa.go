//go:build go1.27

package cnsa20

import (
	"crypto/mldsa"

	"github.com/deadpoets/secmem"
	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
)

func mldsaSets(b *secmem.SecureBuffer, params mldsa.Parameters) {
	secmemcrypto.GenerateMLDSASigner(mldsa.MLDSA44()) // want `^secmem-lint: GenerateMLDSASigner: ML-DSA-44 is not in CNSA 2\.0; use mldsa\.MLDSA87\(\)$`
	secmemcrypto.NewMLDSASigner(mldsa.MLDSA65(), b)   // want `ML-DSA-65 is not in CNSA 2\.0; use mldsa\.MLDSA87\(\)$`
	set := mldsa.MLDSA65()
	secmemcrypto.GenerateMLDSASigner(set) // want `ML-DSA-65 is not in CNSA 2\.0`

	secmemcrypto.GenerateMLDSASigner(mldsa.MLDSA87())
	secmemcrypto.NewMLDSASigner(mldsa.MLDSA87(), b)
	secmemcrypto.GenerateMLDSASigner(params) // ok: the source does not say which
}

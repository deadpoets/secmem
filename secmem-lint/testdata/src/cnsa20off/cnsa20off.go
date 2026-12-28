// Package cnsa20off calls what -cnsa20 reports. Without the flag, and with
// -strict alone, nothing is.
package cnsa20off

import (
	"crypto/sha256"

	"github.com/deadpoets/secmem"
	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
)

func offTheList(s []byte, b, out *secmem.SecureBuffer) {
	secmemcrypto.NewEd25519Signer(b)
	secmemcrypto.GenerateRSASigner(2048)
	secmemcrypto.HKDFInto(sha256.New, s, s, s, out)
	secmemcrypto.Argon2DeriveInto(s, s, out)
}

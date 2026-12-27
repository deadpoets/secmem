//go:build !go1.27

package secmemcrypto

import (
	"encoding/asn1"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

// mldsaFromPKCS8 refuses an ML-DSA key by name: the signer for one needs
// crypto/mldsa, which Go 1.26 does not have.
func mldsaFromPKCS8(asn1.ObjectIdentifier, cryptobyte.String, []byte, options) (Signer, error) {
	return nil, fmt.Errorf("%w: ML-DSA keys need a build made with Go 1.27 or later", ErrUnsupportedKey)
}

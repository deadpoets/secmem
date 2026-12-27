//go:build go1.27

package secmemcrypto

import (
	"bytes"
	"crypto/mldsa"
	"encoding/asn1"
	"fmt"
	"unsafe"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	keygen "github.com/deadpoets/secmem/secmem-crypto/internal/mldsa"
)

// mldsaParamsFromOID maps the three pure ML-DSA identifiers (RFC 9881).
func mldsaParamsFromOID(oid asn1.ObjectIdentifier) (mldsa.Parameters, bool) {
	switch {
	case oid.Equal(oidMLDSA44):
		return mldsa.MLDSA44(), true
	case oid.Equal(oidMLDSA65):
		return mldsa.MLDSA65(), true
	case oid.Equal(oidMLDSA87):
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// mldsaFromPKCS8 builds a signer from priv, the contents of the privateKey
// field of a PKCS#8 file whose algorithm is oid, and checks the file's public
// key, if any, against the derived one. RFC 9881 allows three forms:
//
//	seed         [0] OCTET STRING (SIZE (32))
//	expandedKey  OCTET STRING
//	both         SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
//
// Go writes the first and openssl, unless told otherwise, the third. In the
// third the expanded key is redundant, and it is compared with what the seed
// expands to: a file whose halves are different keys is damaged or was
// tampered with, and other software may sign with the half this package would
// ignore. The second is refused: the seed cannot be recovered from it, and
// the seed is what an MLDSASigner keeps.
func mldsaFromPKCS8(oid asn1.ObjectIdentifier, priv cryptobyte.String, pub []byte, o options) (Signer, error) {
	params, ok := mldsaParamsFromOID(oid)
	if !ok {
		return nil, fmt.Errorf("%w: PKCS#8 algorithm %s", ErrUnsupportedKey, oidForError(oid))
	}
	if err := o.checkFIPS("secmemcrypto: new ML-DSA key"); err != nil {
		return nil, err
	}
	var seed, expanded cryptobyte.String
	seedOnly := cbasn1.Tag(0).ContextSpecific()
	switch {
	case priv.PeekASN1Tag(seedOnly):
		if !priv.ReadASN1(&seed, seedOnly) {
			return nil, errMalformed
		}
	case priv.PeekASN1Tag(cbasn1.SEQUENCE):
		var both cryptobyte.String
		if !priv.ReadASN1(&both, cbasn1.SEQUENCE) ||
			!both.ReadASN1(&seed, cbasn1.OCTET_STRING) ||
			!both.ReadASN1(&expanded, cbasn1.OCTET_STRING) || !both.Empty() ||
			len(expanded) != keygen.ExpandedSize(mldsaSet(params)) {
			return nil, errMalformed
		}
	case priv.PeekASN1Tag(cbasn1.OCTET_STRING):
		if !priv.ReadASN1(&expanded, cbasn1.OCTET_STRING) || !priv.Empty() ||
			len(expanded) != keygen.ExpandedSize(mldsaSet(params)) {
			return nil, errMalformed
		}
		return nil, fmt.Errorf("%w: ML-DSA key in expanded form only, without its seed", ErrUnsupportedKey)
	default:
		return nil, errMalformed
	}
	if !priv.Empty() {
		return nil, errMalformed
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrBadSeedLength, len(seed), mldsa.PrivateKeySize)
	}

	seedBuf, err := copyToBuffer(seed, o.buf)
	if err != nil {
		return nil, err
	}
	s, err := newMLDSASigner(params, seedBuf, o.buf)
	if err != nil {
		_ = seedBuf.Destroy()
		return nil, err
	}
	if expanded != nil {
		if err := s.checkExpanded(expanded); err != nil {
			_ = s.Destroy()
			return nil, err
		}
	}
	if pub != nil && !bytes.Equal(pub, s.pub.Bytes()) {
		_ = s.Destroy()
		return nil, fmt.Errorf("%w: public key does not match private key", errMalformed)
	}
	return s, nil
}

var errMLDSAHalves = fmt.Errorf("%w: ML-DSA seed and expanded key are different keys", errMalformed)

// checkExpanded returns nil if sk is the FIPS 204 encoding of s's key.
func (s *MLDSASigner) checkExpanded(sk []byte) error {
	return runHeld(func() error {
		return s.keyBuf.WithBytesErr(func(region []byte) error {
			return checkExpandedHere(region, sk)
		})
	})
}

// checkExpandedHere is checkExpanded on the current goroutine. The comparison
// puts secret polynomials on the stack, so it is wiped like every other use of
// the key.
//
//go:noinline
func checkExpandedHere(region, sk []byte) error {
	if _, err := mldsaRegionKey(region); err != nil {
		return err
	}
	//nolint:gosec // G103: audited — the view mldsaRegionKey just checked, as the type of identical layout (mldsaLayoutErr).
	key := (*keygen.PrivateKey)(unsafe.Pointer(unsafe.SliceData(region)))
	wipeWideBand()
	defer wipeWideBand()
	if !key.MatchesExpanded(sk) {
		return errMLDSAHalves
	}
	return nil
}

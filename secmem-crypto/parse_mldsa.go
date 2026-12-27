//go:build go1.27

package secmemcrypto

import (
	"bytes"
	"crypto/mldsa"
	"encoding/asn1"
	"fmt"
	"unsafe"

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

// mldsaFromPKCS8 builds a signer from the ML-DSA key in f and checks the
// file's public key, if any, against the derived one. RFC 9881 allows the three
// forms readSeedForms reads. Go writes the seed alone and openssl, unless told
// otherwise, both. There the expanded key is redundant, and it is compared with
// what the seed expands to: a file whose halves are different keys is damaged or
// was tampered with, and other software may sign with the half this package
// would ignore. The expanded key alone is refused: the seed cannot be recovered
// from it, and the seed is what an MLDSASigner keeps.
func mldsaFromPKCS8(f pkcs8Info, o options) (Signer, error) {
	params, ok := mldsaParamsFromOID(f.oid)
	if !ok {
		return nil, fmt.Errorf("%w: PKCS#8 algorithm %s", ErrUnsupportedKey, oidForError(f.oid))
	}
	if err := o.checkFIPS("secmemcrypto: new ML-DSA key"); err != nil {
		return nil, err
	}
	seed, expanded, err := readSeedForms(f.priv, keygen.ExpandedSize(mldsaSet(params)))
	if err != nil {
		return nil, err
	}
	if seed == nil {
		return nil, fmt.Errorf("%w: ML-DSA key in expanded form only, without its seed", ErrUnsupportedKey)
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
	if f.pub != nil && !bytes.Equal(f.pub, s.pub.Bytes()) {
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

// parse_mlkem.go is ParsePrivateKey's counterpart for ML-KEM keys, which are
// not signers: PKCS#8 files (RFC 9935), plain or under PBES2, opened into an
// MLKEM768Key or MLKEM1024Key by the same route and under the same rules.

package secmemcrypto

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/deadpoets/secmem"

	kem "github.com/deadpoets/secmem/secmem-crypto/internal/mlkem"
)

// DecapsulationKey is what [MLKEM768Key] and [MLKEM1024Key] both satisfy, and
// the static type [ParseDecapsulationKey] returns; type-switch on it when the
// parameter set matters.
type DecapsulationKey interface {
	// EncapsulationKeyBytes returns the public encapsulation key.
	EncapsulationKeyBytes() ([]byte, error)
	// Decapsulate recovers the shared key from a ciphertext, in a new
	// buffer the caller must Destroy.
	Decapsulate(ciphertext []byte) (*secmem.SecureBuffer, error)
	// Destroy wipes and releases the key material. Idempotent.
	Destroy() error
}

var (
	_ DecapsulationKey = (*MLKEM768Key)(nil)
	_ DecapsulationKey = (*MLKEM1024Key)(nil)
)

// ParseDecapsulationKey parses an unencrypted ML-KEM-768 or ML-KEM-1024 private
// key and returns it held in a [secmem.SecureBuffer], as an [MLKEM768Key] or an
// [MLKEM1024Key]. The caller owns the result and must call Destroy. It is
// [ParsePrivateKey] for keys that decapsulate instead of sign, and the same
// holds here of what it puts on the heap (nothing secret), of its errors and of
// data, which is neither wiped nor retained.
//
// The file is PKCS#8 (RFC 9935), as PEM ("PRIVATE KEY") or bare DER. It must
// hold the 64-byte seed, alone or together with the expanded key, as openssl
// writes it by default. The two are checked against each other, as is a public
// key in the file, and a mismatch is an error. A file with the expanded key
// alone is [ErrUnsupportedKey]: the seed, which is what these types keep,
// cannot be recovered from it. So are ML-KEM-512 and every other kind of key.
//
// A passphrase-protected file is an error wrapping [ErrEncryptedKey]; see
// [ParseDecapsulationKeyWithPassphrase]. In FIPS 140-3 mode every file is
// refused with [ErrFIPSMode] unless opts include [AllowOutsideFIPSModule].
func ParseDecapsulationKey(data []byte, opts ...Option) (DecapsulationKey, error) {
	return openDecapsulationKey(data, resolveOptions(opts), func(o options) (DecapsulationKey, error) {
		return parseDecapsulationKey(data, o)
	})
}

// ParseDecapsulationKeyWithPassphrase is [ParseDecapsulationKey] for a
// passphrase-protected PKCS#8 file ("ENCRYPTED PRIVATE KEY"). The protection
// schemes, their caps, the memory a scrypt file needs and the single error for
// everything that fails after the derivation are
// [ParsePrivateKeyWithPassphrase]'s, except that the refusal of a file that
// decrypts to another kind of key says so. A file that is not protected is
// [ErrNotEncrypted].
func ParseDecapsulationKeyWithPassphrase(data, passphrase []byte, opts ...Option) (DecapsulationKey, error) {
	return openDecapsulationKey(data, resolveOptions(opts), func(o options) (DecapsulationKey, error) {
		if len(passphrase) == 0 {
			return nil, errors.New("empty passphrase")
		}
		return parseEncryptedDecapsulationKey(data, passphrase, o)
	})
}

// openDecapsulationKey runs parse in a Scrub window, past the checks both entry
// points begin with.
func openDecapsulationKey(data []byte, o options, parse func(options) (DecapsulationKey, error)) (DecapsulationKey, error) {
	const op = "secmemcrypto: parse decapsulation key"
	if err := o.checkFIPS(op); err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, errors.New(op + ": empty input")
	}
	var k DecapsulationKey
	err := secmem.ScrubErr(func() error {
		var perr error
		k, perr = parse(o)
		return perr
	})
	if err != nil {
		return nil, fmt.Errorf(op+": %w", err)
	}
	return k, nil
}

var (
	errNotDecapsulation = fmt.Errorf("%w: not an ML-KEM key (ParsePrivateKey opens signing keys)", ErrUnsupportedKey)

	// errPBES2NotMLKEM is errPBES2Unsupported for these entry points: fixed
	// text, for the reason given there.
	errPBES2NotMLKEM = fmt.Errorf("%w: the encrypted PKCS#8 file does not hold an ML-KEM-768 or ML-KEM-1024 key with its seed", ErrUnsupportedKey)

	errMLKEMHalves = fmt.Errorf("%w: ML-KEM seed and expanded key are different keys", errMalformed)
)

// parseDecapsulationKey is ParseDecapsulationKey's body. Containers are
// recognised as parsePrivateKey does, and the ones that cannot hold an ML-KEM
// key are refused before anything in them is decoded.
func parseDecapsulationKey(data []byte, o options) (DecapsulationKey, error) {
	var (
		blob *secmem.SecureBuffer
		err  error
	)
	switch {
	case bytes.HasPrefix(data, opensshMagic):
		return nil, errNotDecapsulation
	case looksLikeDER(data):
		if blob, err = copyToBuffer(data, o.buf); err != nil {
			return nil, err
		}
		kind, err := derKind(blob)
		if err == nil && kind != cbasn1.SEQUENCE {
			err = errNotDecapsulation // SEC 1 or PKCS#1
		}
		if err != nil {
			_ = blob.Destroy()
			return nil, err
		}
	case bytes.Contains(data, pemBegin):
		typ, body, perr := pemBlock(data)
		if perr != nil {
			return nil, perr
		}
		switch string(typ) { // comparison only: no string is allocated
		case pkcs8PEMType, encryptedPKCS8PEMType:
		case opensshPEMType, "EC PRIVATE KEY", "RSA PRIVATE KEY":
			return nil, errNotDecapsulation
		default:
			return nil, fmt.Errorf("%w: PEM block type %s", ErrUnsupportedKey, labelForError(typ))
		}
		if blob, err = decodePEMBody(body, o.buf); err != nil {
			return nil, err
		}
		if string(typ) == encryptedPKCS8PEMType {
			err := blob.WithBytesErr(encryptedPKCS8Error)
			_ = blob.Destroy()
			return nil, err
		}
	default:
		return nil, fmt.Errorf("%w: not PEM or DER", errMalformed)
	}
	return decapsulationKeyFromPKCS8(blob, o)
}

// parseEncryptedDecapsulationKey is ParseDecapsulationKeyWithPassphrase's body.
func parseEncryptedDecapsulationKey(data, passphrase []byte, o options) (DecapsulationKey, error) {
	var (
		blob *secmem.SecureBuffer
		err  error
	)
	switch {
	case bytes.HasPrefix(data, opensshMagic):
		return nil, errNotDecapsulation
	case looksLikeDER(data):
		if err := derIsEncrypted(data); err != nil {
			return nil, err
		}
		blob, err = copyToBuffer(data, o.buf)
	case bytes.Contains(data, pemBegin):
		typ, body, perr := pemBlock(data)
		if errors.Is(perr, ErrEncryptedKey) {
			return nil, fmt.Errorf("%w: %w", ErrUnsupportedKey, errLegacyPEM)
		}
		if perr != nil {
			return nil, perr
		}
		switch string(typ) { // comparison only: no string is allocated
		case encryptedPKCS8PEMType:
			blob, err = decodePEMBody(body, o.buf)
		case pkcs8PEMType:
			return nil, ErrNotEncrypted
		case opensshPEMType, "EC PRIVATE KEY", "RSA PRIVATE KEY":
			return nil, errNotDecapsulation
		default:
			return nil, fmt.Errorf("%w: PEM block type %s", ErrUnsupportedKey, labelForError(typ))
		}
	default:
		return nil, fmt.Errorf("%w: not PEM or DER", errMalformed)
	}
	if err != nil {
		return nil, err
	}
	plain, err := decryptPKCS8(blob, passphrase, o)
	if err != nil {
		return nil, err
	}
	k, err := decapsulationKeyFromPKCS8(plain, o)
	if errors.Is(err, ErrUnsupportedKey) {
		return nil, errPBES2NotMLKEM
	}
	if err != nil {
		return nil, errPBES2Decrypt
	}
	return k, nil
}

// decapsulationKeyFromPKCS8 reads a PrivateKeyInfo in place and builds the key
// it holds. blob is destroyed on every path.
func decapsulationKeyFromPKCS8(blob *secmem.SecureBuffer, o options) (DecapsulationKey, error) {
	var k DecapsulationKey
	err := blob.WithBytesErr(func(der []byte) error {
		f, err := readPKCS8(der)
		if err != nil {
			return err
		}
		if f.oid.Equal(oidMLKEM512) {
			return fmt.Errorf("%w: ML-KEM-512", ErrUnsupportedKey)
		}
		set := mlkemSetFromOID(f.oid)
		if set == nil {
			return errNotDecapsulation
		}
		if !f.params.Empty() { // RFC 9935: parameters MUST be absent
			return errMalformed
		}
		k, err = set.fromPKCS8(f, o)
		return err
	})
	_ = blob.Destroy()
	if err != nil {
		return nil, err
	}
	return k, nil
}

func mlkemSetFromOID(oid asn1.ObjectIdentifier) *mlkemSet {
	switch {
	case oid.Equal(oidMLKEM768):
		return &mlkem768
	case oid.Equal(oidMLKEM1024):
		return &mlkem1024
	}
	return nil
}

// fromPKCS8 builds the key in f. RFC 9935 allows the three forms RFC 9881 does
// for ML-DSA, and they are treated as mldsaFromPKCS8 treats those.
func (p *mlkemSet) fromPKCS8(f pkcs8Info, o options) (DecapsulationKey, error) {
	seed, expanded, err := readSeedForms(f.priv, p.dkSize)
	if err != nil {
		return nil, err
	}
	if seed == nil {
		return nil, fmt.Errorf("%w: ML-KEM key in expanded form only, without its seed", ErrUnsupportedKey)
	}
	if len(seed) != kem.SeedSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrBadSeedLength, len(seed), kem.SeedSize)
	}
	seedBuf, err := copyToBuffer(seed, o.buf)
	if err != nil {
		return nil, err
	}
	ek, err := p.publicKey(seedBuf)
	if err == nil && expanded != nil {
		err = p.checkExpanded(seedBuf, expanded)
	}
	if err == nil && f.pub != nil && !bytes.Equal(f.pub, ek) {
		err = fmt.Errorf("%w: public key does not match private key", errMalformed)
	}
	if err != nil {
		_ = seedBuf.Destroy()
		return nil, err
	}
	return p.wrap(seedBuf, ek, o.buf), nil
}

// readSeedForms reads the privateKey contents of an ML-KEM or ML-DSA file:
//
//	seed         [0] OCTET STRING
//	expandedKey  OCTET STRING
//	both         SEQUENCE { seed OCTET STRING, expandedKey OCTET STRING }
//
// The part a file does not have is nil. expandedSize is the only length the
// second may have; the seed's is for the caller to check.
func readSeedForms(priv cryptobyte.String, expandedSize int) (seed, expanded []byte, err error) {
	var s, e cryptobyte.String
	seedOnly := cbasn1.Tag(0).ContextSpecific()
	switch {
	case priv.PeekASN1Tag(seedOnly):
		if !priv.ReadASN1(&s, seedOnly) || !priv.Empty() {
			return nil, nil, errMalformed
		}
		return s, nil, nil
	case priv.PeekASN1Tag(cbasn1.SEQUENCE):
		var both cryptobyte.String
		if !priv.ReadASN1(&both, cbasn1.SEQUENCE) || !priv.Empty() ||
			!both.ReadASN1(&s, cbasn1.OCTET_STRING) ||
			!both.ReadASN1(&e, cbasn1.OCTET_STRING) || !both.Empty() ||
			len(e) != expandedSize {
			return nil, nil, errMalformed
		}
		return s, e, nil
	case priv.PeekASN1Tag(cbasn1.OCTET_STRING):
		if !priv.ReadASN1(&e, cbasn1.OCTET_STRING) || !priv.Empty() || len(e) != expandedSize {
			return nil, nil, errMalformed
		}
		return nil, e, nil
	default:
		return nil, nil, errMalformed
	}
}

// checkExpanded returns nil if dk is the FIPS 203 encoding of the key seedBuf
// expands to.
func (p *mlkemSet) checkExpanded(seedBuf *secmem.SecureBuffer, dk []byte) error {
	return runHeld(func() error { return p.checkExpandedHere(seedBuf, dk) })
}

// checkExpandedHere is checkExpanded on the current goroutine's stack.
func (p *mlkemSet) checkExpandedHere(seedBuf *secmem.SecureBuffer, dk []byte) error {
	return seedBuf.WithBytesErr(func(seed []byte) error {
		if !p.matchWiped((*[kem.SeedSize]byte)(seed), dk) {
			return errMLKEMHalves
		}
		return nil
	})
}

// matchWiped is expandWiped for p.match.
//
//go:noinline
func (p *mlkemSet) matchWiped(seed *[kem.SeedSize]byte, dk []byte) bool {
	wipeWideBand()
	defer wipeWideBand()
	return p.match(seed, dk)
}

//go:noinline
func matchMLKEM768(seed *[kem.SeedSize]byte, b []byte) bool {
	var dk kem.DecapsulationKey768
	dk.Expand(seed)
	return dk.MatchesExpanded(b)
}

//go:noinline
func matchMLKEM1024(seed *[kem.SeedSize]byte, b []byte) bool {
	var dk kem.DecapsulationKey1024
	dk.Expand(seed)
	return dk.MatchesExpanded(b)
}

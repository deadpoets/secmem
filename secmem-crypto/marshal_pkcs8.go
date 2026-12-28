// marshal_pkcs8.go is the PKCS#8 egress for the keys stored as a short secret:
// Ed25519, ML-DSA and ML-KEM seeds and X25519 scalars. Like marshal_openssh.go
// it assembles the file inside SecureBuffers, so that the only heap objects are
// public (the structure around the key, the salt, the IV) or, for the passphrase
// form, the AES key schedule, which is wiped.

package secmemcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"

	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/deadpoets/secmem"
	"github.com/deadpoets/secmem/secmem-crypto/internal/x25519"
)

const (
	pkcs8PEMType          = "PRIVATE KEY"
	encryptedPKCS8PEMType = "ENCRYPTED PRIVATE KEY"
)

// PKCS8KDFIterations is the PBKDF2-HMAC-SHA-256 cost the
// MarshalPKCS8PrivateKeyWithPassphrase methods write: OWASP's 2023 figure. It is
// under [MaxPBKDF2Iterations], so [ParsePrivateKeyWithPassphrase] opens what
// they write. The file names the count, so a minor release may raise it.
const PKCS8KDFIterations = 600_000

// pkcs8SHA512Iterations is the count PKCS8PBKDF2SHA512 names, on the terms of
// PKCS8KDFIterations: what OWASP's Password Storage Cheat Sheet gives for
// PBKDF2-HMAC-SHA512, beside its 600,000 for SHA-256, as of December 2026.
const pkcs8SHA512Iterations = 220_000

const pkcs8SaltLen = 16

// The scrypt cost PKCS8Scrypt names. N·r·128 is 16 MiB; OpenSSL refuses the next
// power of two, whose working set passes its 32 MiB limit, so p makes up the rest.
const pkcs8ScryptN, pkcs8ScryptR, pkcs8ScryptP = 1 << 14, 8, 5

// PKCS8KDF names a function that stretches the passphrase of an exported PKCS#8
// file, together with its cost.
type PKCS8KDF int

const (
	// PKCS8PBKDF2 is PBKDF2-HMAC-SHA-256 at [PKCS8KDFIterations], which the
	// MarshalPKCS8PrivateKeyWithPassphrase methods use. Nearly every program
	// that opens encrypted PKCS#8 files has it, and it needs no memory to speak
	// of. That is also its weakness: guessing on many cheap cores at once costs
	// an attacker nothing extra.
	//
	// Suite: not CNSA. NIST-approved. The hash is SHA-256. For SHA-512 use [PKCS8PBKDF2SHA512].
	PKCS8PBKDF2 PKCS8KDF = iota + 1

	// PKCS8Scrypt is scrypt (RFC 7914) with N=16384, r=8 and p=5, one of
	// OWASP's recommended settings. Every guess takes 16 MiB as well as time,
	// which protects a passphrase a person chose better. openssl opens it with
	// its default limits, and so does this package; other programs may not.
	//
	// Writing or opening such a file locks a little over 16 MiB for the
	// duration, more than many systems allow by default: see
	// [secmem.EnsureMemlockLimit]. Where the memory cannot be locked the call
	// fails. It never falls back to PBKDF2.
	//
	// Suite: not CNSA. Not NIST-approved.
	PKCS8Scrypt

	// PKCS8PBKDF2SHA512 is PBKDF2-HMAC-SHA-512 at 220,000 iterations, OWASP's
	// figure for that hash; the file names the count, so a minor release may
	// raise it. It is for a policy that does not accept SHA-256, and no harder to
	// guess against than PKCS8PBKDF2. openssl opens it, and so does this package;
	// a program that knows PBKDF2 with SHA-1 and SHA-256 only does not.
	//
	// Suite: not CNSA, which names no function for passwords. Its hash, SHA-512, and the file's cipher, AES-256, are in CNSA 2.0. NIST-approved.
	PKCS8PBKDF2SHA512
)

// PKCS8PassphraseParams chooses the passphrase protection of an exported PKCS#8
// file.
type PKCS8PassphraseParams struct {
	// KDF must be set: zero is an error, so that a caller who leaves it out
	// learns that no choice was made.
	KDF PKCS8KDF
}

// MarshalPKCS8PrivateKey renders s as an unencrypted PKCS#8 private-key PEM file
// ("PRIVATE KEY", RFC 8410) in a new SecureBuffer, which the caller owns and
// must Destroy. It is the form [crypto/x509.MarshalPKCS8PrivateKey] and openssl
// write, and [ParsePrivateKey] and both of those read it. The file is assembled
// in locked memory, with no heap copy of the key or its base64 form.
//
// Returns an error wrapping [secmem.ErrDestroyed] or [secmem.ErrSealed] when the
// seed is not accessible.
func (s *Ed25519Signer) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) {
	if s == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8(s.seedBuf, s.buf, ed25519PKCS8)
}

// MarshalPKCS8PrivateKeyWithPassphrase is
// [Ed25519Signer.MarshalPKCS8PrivateKey] with the key encrypted under
// passphrase ("ENCRYPTED PRIVATE KEY"): PBES2 with PBKDF2-HMAC-SHA-256 at
// [PKCS8KDFIterations] over a fresh salt, and AES-256-CBC. openssl and
// [ParsePrivateKeyWithPassphrase] open it; crypto/x509 reads no encrypted
// PKCS#8. An empty passphrase is an error, not an unencrypted file.
//
// PBKDF2 costs an attacker time and no memory.
// [Ed25519Signer.MarshalPKCS8PrivateKeyWithPassphraseParams] can use scrypt, which
// protects a passphrase a person chose better. The format authenticates nothing:
// a file someone has altered is not always noticed.
//
// passphrase is only read. The key derivation works in locked memory. The one
// secret on the heap is the AES key schedule crypto/aes allocates, wiped before
// this returns; if it cannot be located on the running toolchain the call fails.
func (s *Ed25519Signer) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	if s == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(s.seedBuf, s.buf, ed25519PKCS8, passphrase, PKCS8PassphraseParams{KDF: PKCS8PBKDF2})
}

// MarshalPKCS8PrivateKeyWithPassphraseParams is
// [Ed25519Signer.MarshalPKCS8PrivateKeyWithPassphrase] with the key derivation
// chosen by the caller from the [PKCS8KDF] constants. Everything else is the
// same.
func (s *Ed25519Signer) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	if s == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(s.seedBuf, s.buf, ed25519PKCS8, passphrase, p)
}

// MarshalPKCS8PrivateKey renders k as an unencrypted PKCS#8 private-key PEM file
// (RFC 9935) holding the seed alone. [ParseDecapsulationKey] and openssl 3.5 and
// later read it. The rest is as for [Ed25519Signer.MarshalPKCS8PrivateKey].
func (k *MLKEM768Key) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8(k.seedBuf, k.buf, mlkem768PKCS8)
}

// MarshalPKCS8PrivateKeyWithPassphrase is [MLKEM768Key.MarshalPKCS8PrivateKey]
// encrypted under passphrase, as
// [Ed25519Signer.MarshalPKCS8PrivateKeyWithPassphrase] does it.
// [ParseDecapsulationKeyWithPassphrase] reads it.
func (k *MLKEM768Key) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(k.seedBuf, k.buf, mlkem768PKCS8, passphrase, PKCS8PassphraseParams{KDF: PKCS8PBKDF2})
}

// MarshalPKCS8PrivateKeyWithPassphraseParams is
// [MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphrase] with the key derivation
// chosen by the caller from the [PKCS8KDF] constants.
func (k *MLKEM768Key) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(k.seedBuf, k.buf, mlkem768PKCS8, passphrase, p)
}

// MarshalPKCS8PrivateKey is [MLKEM768Key.MarshalPKCS8PrivateKey] for ML-KEM-1024.
func (k *MLKEM1024Key) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8(k.seedBuf, k.buf, mlkem1024PKCS8)
}

// MarshalPKCS8PrivateKeyWithPassphrase is
// [MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphrase] for ML-KEM-1024.
func (k *MLKEM1024Key) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(k.seedBuf, k.buf, mlkem1024PKCS8, passphrase, PKCS8PassphraseParams{KDF: PKCS8PBKDF2})
}

// MarshalPKCS8PrivateKeyWithPassphraseParams is
// [MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphraseParams] for ML-KEM-1024.
func (k *MLKEM1024Key) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(k.seedBuf, k.buf, mlkem1024PKCS8, passphrase, p)
}

// MarshalPKCS8PrivateKey renders k as an unencrypted PKCS#8 private-key PEM file
// (RFC 8410) holding the scalar as it was given, unclamped if it was. It is the
// form [crypto/x509.MarshalPKCS8PrivateKey] and openssl write; [ParseX25519Key]
// and both of those read it. The rest is as for
// [Ed25519Signer.MarshalPKCS8PrivateKey].
func (k *X25519Key) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8(k.scalarBuf, k.buf, x25519PKCS8)
}

// MarshalPKCS8PrivateKeyWithPassphrase is [X25519Key.MarshalPKCS8PrivateKey]
// encrypted under passphrase, as
// [Ed25519Signer.MarshalPKCS8PrivateKeyWithPassphrase] does it.
// [ParseX25519KeyWithPassphrase] reads it.
func (k *X25519Key) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(k.scalarBuf, k.buf, x25519PKCS8, passphrase, PKCS8PassphraseParams{KDF: PKCS8PBKDF2})
}

// MarshalPKCS8PrivateKeyWithPassphraseParams is
// [X25519Key.MarshalPKCS8PrivateKeyWithPassphrase] with the key derivation
// chosen by the caller from the [PKCS8KDF] constants.
func (k *X25519Key) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(k.scalarBuf, k.buf, x25519PKCS8, passphrase, p)
}

// pkcs8Seed is how a key type's seed sits in a PrivateKeyInfo: the algorithm,
// the tag of the element inside the privateKey field that holds the seed, and
// the seed's length, with the error for any other.
type pkcs8Seed struct {
	oid    asn1.ObjectIdentifier
	tag    cbasn1.Tag
	size   int
	badLen error
}

// check re-checks, inside a borrow, the length the constructor checked: see
// checkX25519Scalar. A shorter seed would make a file nothing opens.
func (k pkcs8Seed) check(seed []byte) error {
	if len(seed) != k.size {
		return fmt.Errorf("%w: got %d, want %d", k.badLen, len(seed), k.size)
	}
	return nil
}

// seedOnlyTag marks the seed-only form of RFC 9881 and RFC 9935.
const seedOnlyTag = cbasn1.Tag(0) | 0x80

var (
	// Both kinds of RFC 8410 key are a CurvePrivateKey, an OCTET STRING.
	ed25519PKCS8 = pkcs8Seed{oidEd25519, cbasn1.OCTET_STRING, ed25519.SeedSize, ErrBadSeedLength}
	x25519PKCS8  = pkcs8Seed{oidX25519, cbasn1.OCTET_STRING, x25519.ScalarSize, ErrBadScalarLength}

	mlkem768PKCS8  = pkcs8Seed{oidMLKEM768, seedOnlyTag, 64, ErrBadSeedLength}
	mlkem1024PKCS8 = pkcs8Seed{oidMLKEM1024, seedOnlyTag, 64, ErrBadSeedLength}
)

func errMarshalNilKey() error { return errMarshal(secmem.ErrDestroyed) }

func errMarshal(err error) error {
	return onePrefix("secmemcrypto: marshal PKCS#8 private key", err)
}

// marshalPKCS8 writes the unencrypted file for the seed in seedBuf.
func marshalPKCS8(seedBuf *secmem.SecureBuffer, b bufferOptions, k pkcs8Seed) (*secmem.SecureBuffer, error) {
	if seedBuf == nil || seedBuf.IsDestroyed() {
		return nil, errMarshal(secmem.ErrDestroyed)
	}
	info, err := k.template()
	if err != nil {
		return nil, errMarshal(err)
	}
	return armourPKCS8(seedBuf, b, k, pkcs8PEMType, info, func(seed, der []byte) error {
		copy(der[len(der)-len(seed):], seed)
		return nil
	})
}

// marshalPKCS8Encrypted writes the file for the seed in seedBuf under
// passphrase, with a fresh salt and IV.
func marshalPKCS8Encrypted(seedBuf *secmem.SecureBuffer, b bufferOptions, k pkcs8Seed, passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	if len(passphrase) == 0 {
		return nil, errMarshal(errors.New("empty passphrase (use MarshalPKCS8PrivateKey for an unencrypted file)"))
	}
	var random [pkcs8SaltLen + aes.BlockSize]byte // public
	f, err := pbes2Export(p, random[:pkcs8SaltLen], random[pkcs8SaltLen:])
	if err != nil {
		return nil, errMarshal(err)
	}
	if _, err := rand.Read(random[:]); err != nil {
		return nil, errMarshal(err)
	}
	return marshalPBES2(seedBuf, b, k, passphrase, f)
}

// pbes2Export is the protection p names, over salt and iv.
func pbes2Export(p PKCS8PassphraseParams, salt, iv []byte) (pbes2File, error) {
	f := pbes2File{prf: hashSHA256, keyLen: 32, salt: salt, iv: iv}
	switch p.KDF {
	case PKCS8PBKDF2:
		f.iter = PKCS8KDFIterations
	case PKCS8PBKDF2SHA512:
		f.prf, f.iter = hashSHA512, pkcs8SHA512Iterations
	case PKCS8Scrypt:
		f.scrypt, f.n, f.r, f.p = true, pkcs8ScryptN, pkcs8ScryptR, pkcs8ScryptP
	default:
		return f, errors.New("PKCS8PassphraseParams.KDF must be PKCS8PBKDF2, PKCS8Scrypt or PKCS8PBKDF2SHA512")
	}
	return f, nil
}

// marshalPBES2 is marshalPKCS8Encrypted with everything it chooses given.
func marshalPBES2(seedBuf *secmem.SecureBuffer, b bufferOptions, k pkcs8Seed, passphrase []byte, f pbes2File) (*secmem.SecureBuffer, error) {
	if seedBuf == nil || seedBuf.IsDestroyed() {
		return nil, errMarshal(secmem.ErrDestroyed)
	}
	info, err := k.template()
	if err != nil {
		return nil, errMarshal(err)
	}
	pad := aes.BlockSize - len(info)%aes.BlockSize
	ctLen := len(info) + pad
	outer, err := pbes2Template(f, ctLen)
	if err != nil {
		return nil, errMarshal(err)
	}
	return armourPKCS8(seedBuf, b, k, encryptedPKCS8PEMType, outer, func(seed, der []byte) error {
		text := der[len(der)-ctLen:]
		n := copy(text, info)
		copy(text[n-len(seed):], seed)
		for i := n; i < ctLen; i++ {
			text[i] = byte(pad) //nolint:gosec // G115: 1..16
		}
		return withPBES2Cipher(b, f, passphrase, func(blk cipher.Block, _ []byte) {
			cbcEncrypt(blk, f.iv, text)
		})
	})
}

// armourPKCS8 copies template into a locked buffer, has fill put the seed into
// it, and returns it as PEM in another. The unarmoured copy is destroyed.
func armourPKCS8(seedBuf *secmem.SecureBuffer, b bufferOptions, k pkcs8Seed, typ string, template []byte, fill func(seed, der []byte) error) (*secmem.SecureBuffer, error) {
	cont, err := b.newEmptyBuffer(len(template))
	if err != nil {
		return nil, errMarshal(fmt.Errorf("allocate container buffer: %w", err))
	}
	defer func() { _ = cont.Destroy() }()
	if err := secmem.ScrubErr(func() error {
		return borrowOrdered(seedBuf, cont, func(seed, der []byte) error {
			if err := k.check(seed); err != nil {
				return err
			}
			copy(der, template)
			return fill(seed, der)
		})
	}); err != nil {
		return nil, errMarshal(err)
	}
	out, err := b.newEmptyBuffer(pemLen(typ, len(template)))
	if err != nil {
		return nil, errMarshal(fmt.Errorf("allocate file buffer: %w", err))
	}
	if err := secmem.ScrubErr(func() error {
		return borrowOrdered(cont, out, func(der, file []byte) error {
			if n := pemEncode(file, typ, der); n != len(file) {
				return errors.New("internal: PEM layout mismatch")
			}
			return nil
		})
	}); err != nil {
		_ = out.Destroy()
		return nil, errMarshal(err)
	}
	return out, nil
}

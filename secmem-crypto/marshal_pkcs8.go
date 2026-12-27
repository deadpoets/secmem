// marshal_pkcs8.go is the PKCS#8 egress for the keys whose stored form is a
// seed: Ed25519, ML-DSA and ML-KEM. Like marshal_openssh.go it assembles the
// file inside SecureBuffers, so that the only heap objects are public (the
// structure around the key, the salt, the IV) or, for the passphrase form, the
// AES key schedule, which is wiped.

package secmemcrypto

import (
	"crypto/aes"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"

	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/deadpoets/secmem"
)

const (
	pkcs8PEMType          = "PRIVATE KEY"
	encryptedPKCS8PEMType = "ENCRYPTED PRIVATE KEY"
)

// PKCS8KDFIterations is the PBKDF2-HMAC-SHA-256 cost the
// MarshalPKCS8PrivateKeyWithPassphrase methods write: OWASP's 2023 figure. It is
// under [MaxPBKDF2Iterations], so [ParsePrivateKeyWithPassphrase] opens what
// they write.
const PKCS8KDFIterations = 600_000

const pkcs8SaltLen = 16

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

// MarshalPKCS8PrivateKeyWithPassphrase is [Ed25519Signer.MarshalPKCS8PrivateKey]
// with the key encrypted under passphrase ("ENCRYPTED PRIVATE KEY"): PBES2 with
// PBKDF2-HMAC-SHA-256 at [PKCS8KDFIterations] over a fresh salt, and AES-256-CBC.
// openssl and [ParsePrivateKeyWithPassphrase] open it; crypto/x509 reads no
// encrypted file. An empty passphrase is an error, not an unencrypted file.
//
// PBKDF2 costs an attacker time and no memory, so it protects a passphrase a
// person chose less than a memory-hard function would; it is used because every
// reader of the format has it. The format authenticates nothing: a file someone
// has altered is not always noticed.
//
// passphrase is only read. The key derivation works in locked memory. The one
// secret on the heap is the AES key schedule crypto/aes allocates, wiped before
// this returns; if it cannot be located on the running toolchain the call fails.
func (s *Ed25519Signer) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	if s == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(s.seedBuf, s.buf, ed25519PKCS8, passphrase)
}

// MarshalPKCS8PrivateKey renders k as an unencrypted PKCS#8 private-key PEM file
// (RFC 9935) holding the seed alone. [ParseDecapsulationKey] and openssl 3.5 and
// later read it. The rest is as for [Ed25519Signer.MarshalPKCS8PrivateKey].
func (k *MLKEM768Key) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8(k.seedBuf, k.buf, pkcs8Seed{oidMLKEM768, seedOnlyTag})
}

// MarshalPKCS8PrivateKeyWithPassphrase is [MLKEM768Key.MarshalPKCS8PrivateKey]
// encrypted under passphrase, as
// [Ed25519Signer.MarshalPKCS8PrivateKeyWithPassphrase] does it.
// [ParseDecapsulationKeyWithPassphrase] reads it.
func (k *MLKEM768Key) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(k.seedBuf, k.buf, pkcs8Seed{oidMLKEM768, seedOnlyTag}, passphrase)
}

// MarshalPKCS8PrivateKey is [MLKEM768Key.MarshalPKCS8PrivateKey] for ML-KEM-1024.
func (k *MLKEM1024Key) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8(k.seedBuf, k.buf, pkcs8Seed{oidMLKEM1024, seedOnlyTag})
}

// MarshalPKCS8PrivateKeyWithPassphrase is
// [MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphrase] for ML-KEM-1024.
func (k *MLKEM1024Key) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, errMarshalNilKey()
	}
	return marshalPKCS8Encrypted(k.seedBuf, k.buf, pkcs8Seed{oidMLKEM1024, seedOnlyTag}, passphrase)
}

// pkcs8Seed is how a key type's seed sits in a PrivateKeyInfo: the algorithm,
// and the tag of the element inside the privateKey field that holds the seed.
type pkcs8Seed struct {
	oid asn1.ObjectIdentifier
	tag cbasn1.Tag
}

// seedOnlyTag marks the seed-only form of RFC 9881 and RFC 9935.
const seedOnlyTag = cbasn1.Tag(0) | 0x80

// ed25519PKCS8 is RFC 8410's CurvePrivateKey, an OCTET STRING.
var ed25519PKCS8 = pkcs8Seed{oidEd25519, cbasn1.OCTET_STRING}

func errMarshalNilKey() error { return errMarshal(secmem.ErrDestroyed) }

func errMarshal(err error) error {
	return fmt.Errorf("secmemcrypto: marshal PKCS#8 private key: %w", err)
}

// marshalPKCS8 writes the unencrypted file for the seed in seedBuf.
func marshalPKCS8(seedBuf *secmem.SecureBuffer, b bufferOptions, k pkcs8Seed) (*secmem.SecureBuffer, error) {
	if seedBuf == nil || seedBuf.IsDestroyed() {
		return nil, errMarshal(secmem.ErrDestroyed)
	}
	info, err := k.template(seedBuf.Len())
	if err != nil {
		return nil, errMarshal(err)
	}
	return armourPKCS8(seedBuf, b, pkcs8PEMType, info, func(seed, der []byte) error {
		copy(der[len(der)-len(seed):], seed)
		return nil
	})
}

// marshalPKCS8Encrypted writes the file for the seed in seedBuf under
// passphrase, with a fresh salt and IV.
func marshalPKCS8Encrypted(seedBuf *secmem.SecureBuffer, b bufferOptions, k pkcs8Seed, passphrase []byte) (*secmem.SecureBuffer, error) {
	if len(passphrase) == 0 {
		return nil, errMarshal(errors.New("empty passphrase (use MarshalPKCS8PrivateKey for an unencrypted file)"))
	}
	var random [pkcs8SaltLen + aes.BlockSize]byte // public
	if _, err := rand.Read(random[:]); err != nil {
		return nil, errMarshal(err)
	}
	return marshalPBES2(seedBuf, b, k, passphrase, random[:pkcs8SaltLen], random[pkcs8SaltLen:], PKCS8KDFIterations)
}

// marshalPBES2 is marshalPKCS8Encrypted with everything it chooses given.
func marshalPBES2(seedBuf *secmem.SecureBuffer, b bufferOptions, k pkcs8Seed, passphrase, salt, iv []byte, iter int) (*secmem.SecureBuffer, error) {
	if seedBuf == nil || seedBuf.IsDestroyed() {
		return nil, errMarshal(secmem.ErrDestroyed)
	}
	info, err := k.template(seedBuf.Len())
	if err != nil {
		return nil, errMarshal(err)
	}
	pad := aes.BlockSize - len(info)%aes.BlockSize
	ctLen := len(info) + pad
	outer, err := pbes2Template(salt, iv, iter, ctLen)
	if err != nil {
		return nil, errMarshal(err)
	}
	return armourPKCS8(seedBuf, b, encryptedPKCS8PEMType, outer, func(seed, der []byte) error {
		text := der[len(der)-ctLen:]
		n := copy(text, info)
		copy(text[n-len(seed):], seed)
		for i := n; i < ctLen; i++ {
			text[i] = byte(pad) //nolint:gosec // G115: 1..16
		}
		return pbes2Encrypt(b, text, passphrase, salt, iv, iter)
	})
}

// pbes2Encrypt encrypts the padded text in place. It is pbes2Decrypt's mirror:
// the derived key and the KDF's state are in one locked buffer for the call.
func pbes2Encrypt(b bufferOptions, text, passphrase, salt, iv []byte, iter int) error {
	const keyLen = 32
	kdfRegion := pbkdf2RegionSize(hashSHA256, len(salt))
	return withScratch(b, kdfRegion+keyLen, func(mem []byte) (err error) {
		key := mem[kdfRegion:]
		pbkdf2Compute(hashSHA256, key, mem[:kdfRegion:kdfRegion], passphrase, salt, iter)
		blk, err := aes.NewCipher(key)
		if err != nil {
			return err
		}
		defer func() {
			if werr := wipeAESBlock(blk); werr != nil {
				err = errors.Join(err, werr)
			}
		}()
		cbcEncrypt(blk, iv, text)
		return nil
	})
}

// armourPKCS8 copies template into a locked buffer, has fill put the seed into
// it, and returns it as PEM in another. The unarmoured copy is destroyed.
func armourPKCS8(seedBuf *secmem.SecureBuffer, b bufferOptions, typ string, template []byte, fill func(seed, der []byte) error) (*secmem.SecureBuffer, error) {
	cont, err := b.newEmptyBuffer(len(template))
	if err != nil {
		return nil, errMarshal(fmt.Errorf("allocate container buffer: %w", err))
	}
	defer func() { _ = cont.Destroy() }()
	if err := secmem.ScrubErr(func() error {
		return borrowOrdered(seedBuf, cont, func(seed, der []byte) error {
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

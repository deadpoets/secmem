// Package cnsa20 covers the -cnsa20 flag: a call to secmem-crypto whose
// algorithm is off the CNSA 2.0 list is reported with its replacement, and a
// call that is on it, or that the source does not decide, is not.
package cnsa20

import (
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/elliptic"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"

	"github.com/deadpoets/secmem"
	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
	"golang.org/x/crypto/blake2b"
)

func signatures(b *secmem.SecureBuffer, curve elliptic.Curve, bits int) {
	secmemcrypto.GenerateEd25519Signer() // want `^secmem-lint: GenerateEd25519Signer: Ed25519 is not in CNSA 2\.0; use GenerateMLDSASigner with mldsa\.MLDSA87\(\)$`
	secmemcrypto.NewEd25519Signer(b)     // want `^secmem-lint: NewEd25519Signer: Ed25519 is not in CNSA 2\.0; use NewMLDSASigner with mldsa\.MLDSA87\(\)$`

	secmemcrypto.GenerateECDSASigner(elliptic.P256()) // want `ECDSA P-256 is not in CNSA 2\.0; use GenerateMLDSASigner`
	secmemcrypto.GenerateECDSASigner(elliptic.P384()) // want `ECDSA P-384 is not in CNSA 2\.0 \(it is in CNSA 1\.0\); use GenerateMLDSASigner`
	secmemcrypto.NewECDSASigner(elliptic.P521(), b)   // want `ECDSA P-521 is not in CNSA 2\.0; use NewMLDSASigner`
	secmemcrypto.NewECDSASigner(curve, b)             // want `NewECDSASigner: ECDSA is not in CNSA 2\.0 \(P-384 is in CNSA 1\.0\); use NewMLDSASigner`
	p256 := elliptic.P256()
	secmemcrypto.NewECDSASigner(p256, b) // want `ECDSA P-256 is not in CNSA 2\.0`

	secmemcrypto.GenerateRSASigner(2048) // want `RSA with 2048 bits is not in CNSA 2\.0; use GenerateMLDSASigner`
	secmemcrypto.GenerateRSASigner(3072) // want `RSA with 3072 bits is not in CNSA 2\.0 \(it is in CNSA 1\.0\); use GenerateMLDSASigner`
	secmemcrypto.GenerateRSASigner(bits) // want `RSA is not in CNSA 2\.0 \(from 3072 bits it is in CNSA 1\.0\)`
	secmemcrypto.NewRSASigner(b)         // want `RSA is not in CNSA 2\.0 \(from 3072 bits it is in CNSA 1\.0\); use NewMLDSASigner`
}

func keyEstablishment(b *secmem.SecureBuffer, data []byte) {
	secmemcrypto.GenerateX25519Key()                      // want `X25519 is not in CNSA 2\.0; use GenerateMLKEM1024Key$`
	secmemcrypto.NewX25519Key(b)                          // want `X25519 is not in CNSA 2\.0; use NewMLKEM1024Key$`
	secmemcrypto.ParseX25519Key(data)                     // want `X25519 is not in CNSA 2\.0; use an ML-KEM-1024 key and ParseDecapsulationKey$`
	secmemcrypto.ParseX25519KeyWithPassphrase(data, data) // want `X25519 is not in CNSA 2\.0; use an ML-KEM-1024 key and ParseDecapsulationKeyWithPassphrase$`
	secmemcrypto.GenerateMLKEM768Key()                    // want `ML-KEM-768 is not in CNSA 2\.0; use GenerateMLKEM1024Key$`
	secmemcrypto.NewMLKEM768Key(b)                        // want `ML-KEM-768 is not in CNSA 2\.0; use NewMLKEM1024Key$`
	secmemcrypto.Encapsulate768(data)                     // want `ML-KEM-768 is not in CNSA 2\.0; use Encapsulate1024$`

	secmemcrypto.GenerateMLKEM1024Key()
	secmemcrypto.NewMLKEM1024Key(b)
	secmemcrypto.Encapsulate1024(data)
}

func newSHA256() hash.Hash { return sha256.New() }
func newSHA384() hash.Hash { return sha512.New384() }

func eitherHash(small bool) hash.Hash {
	if small {
		return sha256.New()
	}
	return sha512.New()
}

func derivations(s []byte, out *secmem.SecureBuffer, h func() hash.Hash, small bool) {
	secmemcrypto.HMACSHA256Into(s, s, out)    // want `HMAC with SHA-256 is not in CNSA 2\.0; use HMACSHA384Into or HMACSHA512Into$`
	secmemcrypto.HKDFSHA256Into(s, s, s, out) // want `HKDF with SHA-256 is not in CNSA 2\.0; use HKDFSHA384Into or HKDFSHA512Into$`
	secmemcrypto.HMACSHA384Into(s, s, out)
	secmemcrypto.HMACSHA512Into(s, s, out)
	secmemcrypto.HKDFSHA384Into(s, s, s, out)
	secmemcrypto.HKDFSHA512Into(s, s, s, out)

	secmemcrypto.HMACInto(sha256.New, s, s, out)           // want `HMACInto: HMAC with SHA-256 is not in CNSA 2\.0; use HMACSHA384Into`
	secmemcrypto.HKDFInto(sha256.New, s, s, s, out)        // want `HKDFInto: HKDF with SHA-256 is not in CNSA 2\.0; use HKDFSHA384Into`
	secmemcrypto.HKDFInto(sha1.New, s, s, s, out)          // want `HKDF with SHA-1 is not`
	secmemcrypto.HKDFInto(sha512.New512_256, s, s, s, out) // want `HKDF with SHA-512/256 is not`
	secmemcrypto.HKDFInto(crypto.SHA256.New, s, s, s, out) // want `HKDF with SHA-256 is not`
	secmemcrypto.HKDFInto(newSHA256, s, s, s, out)         // want `HKDF with SHA-256 is not`
	local := sha256.New
	secmemcrypto.HKDFInto(local, s, s, s, out)                                                   // want `HKDF with SHA-256 is not`
	secmemcrypto.HKDFInto(func() hash.Hash { return sha3.New512() }, s, s, s, out)               // want `HKDF with SHA3-512 is not`
	secmemcrypto.HMACInto(func() hash.Hash { return crypto.SHA3_256.New() }, s, s, out)          // want `HMAC with SHA3-256 is not`
	secmemcrypto.HMACInto(func() hash.Hash { h, _ := blake2b.New256(nil); return h }, s, s, out) // want `HMAC with BLAKE2b is not`

	secmemcrypto.HMACInto(sha512.New384, s, s, out)
	secmemcrypto.HKDFInto(sha512.New, s, s, s, out)
	secmemcrypto.HKDFInto(crypto.SHA384.New, s, s, s, out)
	secmemcrypto.HKDFInto(newSHA384, s, s, s, out)
	secmemcrypto.HKDFInto(func() hash.Hash { return sha512.New() }, s, s, s, out)

	// Not recognisable: a parameter, a literal calling something else, two hashes.
	secmemcrypto.HKDFInto(h, s, s, s, out)
	secmemcrypto.HKDFInto(func() hash.Hash { return eitherHash(small) }, s, s, s, out)
	secmemcrypto.HKDFInto(func() hash.Hash {
		if small {
			return sha256.New()
		}
		return sha512.New()
	}, s, s, s, out)
}

func parameterDefault(h func() hash.Hash, s []byte, out *secmem.SecureBuffer) {
	if h == nil {
		h = sha256.New
	}
	secmemcrypto.HKDFInto(h, s, s, s, out) // ok: h is usually the caller's
}

func passwords(ctx context.Context, s []byte, p secmemcrypto.Argon2Params, out *secmem.SecureBuffer) {
	secmemcrypto.Argon2DeriveInto(s, s, out)               // want `Argon2 is not in CNSA 2\.0, which lists no password hash$`
	secmemcrypto.Argon2IDKeyInto(s, s, 1, 64*1024, 4, out) // want `Argon2 is not in CNSA 2\.0`
	secmemcrypto.Argon2Into(s, s, p, out)                  // want `Argon2 is not in CNSA 2\.0`
	secmemcrypto.Argon2IntoContext(ctx, s, s, p, out)      // want `Argon2 is not in CNSA 2\.0`
	secmemcrypto.NewArgon2Workspace(64*1024, 4)            // want `Argon2 is not in CNSA 2\.0`
	pool, _ := secmemcrypto.NewArgon2Pool(2, 64*1024, 4)   // want `Argon2 is not in CNSA 2\.0`
	pool.Derive(s, s, p, out)                              // ok: reported where the pool is made
	secmemcrypto.BcryptPBKDFInto(s, s, 16, out)            // want `bcrypt_pbkdf is not in CNSA 2\.0, which lists no password hash$`
}

func keyFiles(ed *secmemcrypto.Ed25519Signer, kem *secmemcrypto.MLKEM1024Key, pass []byte, given secmemcrypto.PKCS8PassphraseParams, kdf secmemcrypto.PKCS8KDF) {
	ed.MarshalOpenSSHPrivateKeyWithPassphrase("", pass)                                               // want `MarshalOpenSSHPrivateKeyWithPassphrase: bcrypt_pbkdf is not in CNSA 2\.0; the OpenSSH key format has no other key derivation$`
	ed.MarshalOpenSSHPrivateKeyWithPassphraseParams("", pass, secmemcrypto.OpenSSHPassphraseParams{}) // want `bcrypt_pbkdf is not in CNSA 2\.0`
	kem.MarshalPKCS8PrivateKeyWithPassphrase(pass)                                                    // want `MarshalPKCS8PrivateKeyWithPassphrase: PBKDF2 with SHA-256 is not in CNSA 2\.0; use MarshalPKCS8PrivateKeyWithPassphraseParams with PKCS8PBKDF2SHA512$`

	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, secmemcrypto.PKCS8PassphraseParams{KDF: secmemcrypto.PKCS8PBKDF2})                               // want `PBKDF2 with SHA-256 is not in CNSA 2\.0`
	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, secmemcrypto.PKCS8PassphraseParams{secmemcrypto.PKCS8Scrypt})                                    // want `scrypt is not in CNSA 2\.0; use PKCS8PBKDF2SHA512$`
	(*secmemcrypto.MLKEM1024Key).MarshalPKCS8PrivateKeyWithPassphraseParams(kem, pass, secmemcrypto.PKCS8PassphraseParams{KDF: secmemcrypto.PKCS8Scrypt}) // want `scrypt is not in CNSA 2\.0`

	params := secmemcrypto.PKCS8PassphraseParams{KDF: secmemcrypto.PKCS8Scrypt}
	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, params) // want `scrypt is not in CNSA 2\.0`
	var later secmemcrypto.PKCS8PassphraseParams
	later.KDF = secmemcrypto.PKCS8Scrypt
	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, later) // want `scrypt is not in CNSA 2\.0`

	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, secmemcrypto.PKCS8PassphraseParams{KDF: secmemcrypto.PKCS8PBKDF2SHA512})

	// Not decided by the source.
	twice := secmemcrypto.PKCS8PassphraseParams{KDF: secmemcrypto.PKCS8Scrypt}
	twice.KDF = kdf
	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, twice)
	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, given)
	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, secmemcrypto.PKCS8PassphraseParams{KDF: kdf})
	kem.MarshalPKCS8PrivateKeyWithPassphraseParams(pass, secmemcrypto.PKCS8PassphraseParams{KDF: 99}) // ok: a KDF this table does not know

	ed.MarshalPKCS8PrivateKey() // ok: no key derivation; the key is reported where it is made
}

func undecided(b *secmem.SecureBuffer, data []byte, s crypto.Signer, aead cipher.AEAD) {
	secmemcrypto.ParsePrivateKey(data)
	secmemcrypto.ParsePrivateKeyWithPassphrase(data, data)
	secmemcrypto.ParseDecapsulationKey(data)
	secmemcrypto.AsSSH(s)
	secmemcrypto.OpenInto(b, aead, nil, data, nil)
	secmemcrypto.WithAESGCM(b, func(cipher.AEAD) error { return nil })
	secmemcrypto.GenerateDicewarePassphrase(8)
}

func allowed() {
	secmemcrypto.GenerateEd25519Signer() //secmem:allow the peer speaks nothing else until its next release
}

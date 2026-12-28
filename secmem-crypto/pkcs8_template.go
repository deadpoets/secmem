// pkcs8_template.go builds the public structure of the files marshal_pkcs8.go
// writes, with zeros where the secret goes. Only this part of an export is
// built on the heap, and it is in a file of its own because the allocation
// tests tell the two apart by file.

package secmemcrypto

import (
	"errors"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// template is the PrivateKeyInfo with zeros where the seed goes, which is at
// its end. It is public.
func (k pkcs8Seed) template() ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(0) // v1: no public key
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(k.oid) })
		b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
			b.AddASN1(k.tag, func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, k.size)) })
		})
	})
	return b.Bytes()
}

// pbes2Template is the EncryptedPrivateKeyInfo for a ciphertext of ctLen bytes
// under f, with zeros in its place at the end. It is public. f is one of the
// forms pbes2Export returns: a PRF is HMAC-SHA-256 or HMAC-SHA-512, and the
// cipher is AES-256-CBC.
func pbes2Template(f pbes2File, ctLen int) ([]byte, error) {
	prf := append(oidHMACArc[:len(oidHMACArc):len(oidHMACArc)], 9) // hmacWithSHA256
	if f.prf == hashSHA512 {
		prf[len(oidHMACArc)] = 11 // hmacWithSHA512
	}
	if !f.scrypt && prfByOID(prf) != f.prf {
		return nil, errors.New("internal: no identifier for this PRF")
	}
	pbkdf2Params := func(b *cryptobyte.Builder) {
		b.AddASN1OctetString(f.salt)
		b.AddASN1Int64(int64(f.iter))
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(prf)
			b.AddASN1NULL()
		})
	}
	scryptParams := func(b *cryptobyte.Builder) {
		b.AddASN1OctetString(f.salt)
		b.AddASN1Int64(int64(f.n))
		b.AddASN1Int64(int64(f.r))
		b.AddASN1Int64(int64(f.p))
	}
	kdf, params := oidPBKDF2, pbkdf2Params
	if f.scrypt {
		kdf, params = oidScrypt, scryptParams
	}
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oidPBES2)
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(kdf)
					b.AddASN1(cbasn1.SEQUENCE, params)
				})
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidAES256CBC)
					b.AddASN1OctetString(f.iv)
				})
			})
		})
		b.AddASN1OctetString(make([]byte, ctLen))
	})
	return b.Bytes()
}

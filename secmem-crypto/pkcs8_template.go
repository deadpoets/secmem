// pkcs8_template.go builds the public structure of the files marshal_pkcs8.go
// writes, with zeros where the secret goes. Only this part of an export is
// built on the heap, and it is in a file of its own because the allocation
// tests tell the two apart by file.

package secmemcrypto

import (
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// template is the PrivateKeyInfo with n zero bytes where the seed goes, which
// is at its end. It is public.
func (k pkcs8Seed) template(n int) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1Int64(0) // v1: no public key
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) { b.AddASN1ObjectIdentifier(k.oid) })
		b.AddASN1(cbasn1.OCTET_STRING, func(b *cryptobyte.Builder) {
			b.AddASN1(k.tag, func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, n)) })
		})
	})
	return b.Bytes()
}

// pbes2Template is the EncryptedPrivateKeyInfo for a ciphertext of ctLen bytes,
// with zeros in its place at the end. It is public.
func pbes2Template(salt, iv []byte, iter, ctLen int) ([]byte, error) {
	oidHMACSHA256 := append(oidHMACArc[:len(oidHMACArc):len(oidHMACArc)], 9)
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
			b.AddASN1ObjectIdentifier(oidPBES2)
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidPBKDF2)
					b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
						b.AddASN1OctetString(salt)
						b.AddASN1Int64(int64(iter))
						b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
							b.AddASN1ObjectIdentifier(oidHMACSHA256)
							b.AddASN1NULL()
						})
					})
				})
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(oidAES256CBC)
					b.AddASN1OctetString(iv)
				})
			})
		})
		b.AddASN1OctetString(make([]byte, ctLen))
	})
	return b.Bytes()
}

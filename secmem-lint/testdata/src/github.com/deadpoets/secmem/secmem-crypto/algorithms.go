package secmemcrypto

import (
	"context"
	"crypto"
	"crypto/cipher"
	"crypto/elliptic"
	"hash"

	"github.com/deadpoets/secmem"
)

// The constructors and helpers -cnsa20 tells apart. mldsa.go has those that
// need crypto/mldsa.

func GenerateEd25519Signer(opts ...Option) (*Ed25519Signer, error) { return nil, nil }
func NewEd25519Signer(seedBuf *secmem.SecureBuffer, opts ...Option) (*Ed25519Signer, error) {
	return nil, nil
}
func GenerateECDSASigner(curve elliptic.Curve, opts ...Option) (*ECDSASigner, error) {
	return nil, nil
}
func NewECDSASigner(curve elliptic.Curve, scalarBuf *secmem.SecureBuffer, opts ...Option) (*ECDSASigner, error) {
	return nil, nil
}
func GenerateRSASigner(bits int, opts ...Option) (*RSASigner, error)               { return nil, nil }
func NewRSASigner(derBuf *secmem.SecureBuffer, opts ...Option) (*RSASigner, error) { return nil, nil }

func NewX25519Key(scalarBuf *secmem.SecureBuffer, opts ...Option) (*X25519Key, error) {
	return nil, nil
}
func ParseX25519Key(data []byte, opts ...Option) (*X25519Key, error) { return nil, nil }
func ParseX25519KeyWithPassphrase(data, passphrase []byte, opts ...Option) (*X25519Key, error) {
	return nil, nil
}
func GenerateMLKEM768Key(opts ...Option) (*MLKEM768Key, error) { return nil, nil }
func NewMLKEM768Key(seedBuf *secmem.SecureBuffer, opts ...Option) (*MLKEM768Key, error) {
	return nil, nil
}
func Encapsulate768(ek []byte, opts ...Option) ([]byte, *secmem.SecureBuffer, error) {
	return nil, nil, nil
}
func GenerateMLKEM1024Key(opts ...Option) (*MLKEM1024Key, error) { return nil, nil }
func NewMLKEM1024Key(seedBuf *secmem.SecureBuffer, opts ...Option) (*MLKEM1024Key, error) {
	return nil, nil
}
func Encapsulate1024(ek []byte, opts ...Option) ([]byte, *secmem.SecureBuffer, error) {
	return nil, nil, nil
}

func HMACInto(h func() hash.Hash, secret, info []byte, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}
func HKDFInto(h func() hash.Hash, secret, salt, info []byte, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}
func HMACSHA256Into(secret, info []byte, out *secmem.SecureBuffer, opts ...Option) error { return nil }
func HMACSHA384Into(secret, info []byte, out *secmem.SecureBuffer, opts ...Option) error { return nil }
func HMACSHA512Into(secret, info []byte, out *secmem.SecureBuffer, opts ...Option) error { return nil }
func HKDFSHA256Into(secret, salt, info []byte, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}
func HKDFSHA384Into(secret, salt, info []byte, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}
func HKDFSHA512Into(secret, salt, info []byte, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}

type Argon2Params struct{}

type Argon2Pool struct{}

func (p *Argon2Pool) Destroy() error { return nil }
func (p *Argon2Pool) Derive(password, salt []byte, params Argon2Params, out *secmem.SecureBuffer) error {
	return nil
}
func NewArgon2Pool(size int, memory uint32, threads uint8, opts ...Option) (*Argon2Pool, error) {
	return nil, nil
}
func Argon2DeriveInto(password, salt []byte, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}
func Argon2IDKeyInto(password, salt []byte, time, memory uint32, threads uint8, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}
func Argon2Into(password, salt []byte, p Argon2Params, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}
func Argon2IntoContext(ctx context.Context, password, salt []byte, p Argon2Params, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}
func BcryptPBKDFInto(password, salt []byte, rounds int, out *secmem.SecureBuffer, opts ...Option) error {
	return nil
}

type DecapsulationKey interface{ Destroy() error }

func ParsePrivateKeyWithPassphrase(data, passphrase []byte, opts ...Option) (Signer, error) {
	return nil, nil
}
func ParseDecapsulationKey(data []byte, opts ...Option) (DecapsulationKey, error) { return nil, nil }

func AsSSH(signer crypto.Signer) (any, error) { return nil, nil }
func OpenInto(out *secmem.SecureBuffer, aead cipher.AEAD, nonce, ciphertext, additionalData []byte) error {
	return nil
}
func WithAESGCM(key *secmem.SecureBuffer, fn func(aead cipher.AEAD) error) error { return nil }
func GenerateDicewarePassphrase(n int, opts ...Option) (*secmem.SecureBuffer, error) {
	return nil, nil
}

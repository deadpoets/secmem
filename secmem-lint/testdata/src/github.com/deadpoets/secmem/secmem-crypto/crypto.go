// Package secmemcrypto is a minimal stand-in for
// github.com/deadpoets/secmem/secmem-crypto: the borrowing accessors the
// analyzer recognizes on that package's types, and the methods that borrow
// the same buffer again (signing, key agreement, marshalling) next to the
// ones that only read the cached public half.
package secmemcrypto

import (
	"crypto"
	"fmt"
	"io"
	"log/slog"

	"github.com/deadpoets/secmem"
)

// Signer mirrors the interface the parsers return.
type Signer interface {
	crypto.Signer
	Destroy() error
}

type Ed25519Signer struct{}

func (s *Ed25519Signer) WithSeed(fn func(seed []byte) error) error { return nil }
func (s *Ed25519Signer) Destroy() error                            { return nil }
func (s *Ed25519Signer) Public() crypto.PublicKey                  { return nil }
func (s *Ed25519Signer) Equal(x crypto.PublicKey) bool             { return false }

func (s *Ed25519Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

func (s *Ed25519Signer) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

func (s *Ed25519Signer) MarshalOpenSSHPrivateKey(comment string) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (s *Ed25519Signer) MarshalOpenSSHPrivateKeyWithPassphrase(comment string, passphrase []byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

type ECDSASigner struct{}

func (s *ECDSASigner) WithScalar(fn func(scalar []byte) error) error { return nil }
func (s *ECDSASigner) Destroy() error                                { return nil }
func (s *ECDSASigner) Public() crypto.PublicKey                      { return nil }

func (s *ECDSASigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

type X25519Key struct{}

func (k *X25519Key) WithScalar(fn func(scalar []byte) error) error    { return nil }
func (k *X25519Key) Destroy() error                                   { return nil }
func (k *X25519Key) PublicKey() ([32]byte, error)                     { return [32]byte{}, nil }
func (k *X25519Key) ConstantTimeEqual(other *X25519Key) (bool, error) { return false, nil }

func (k *X25519Key) SharedSecret(peerPub [32]byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

type RSASigner struct{}

func (s *RSASigner) WithDER(fn func(der []byte) error) error { return nil }
func (s *RSASigner) Destroy() error                          { return nil }
func (s *RSASigner) Public() crypto.PublicKey                { return nil }

func (s *RSASigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

type MLKEM768Key struct{}

func (k *MLKEM768Key) WithSeed(fn func(seed []byte) error) error { return nil }
func (k *MLKEM768Key) Destroy() error                            { return nil }
func (k *MLKEM768Key) EncapsulationKeyBytes() ([]byte, error)    { return nil, nil }

func (k *MLKEM768Key) Decapsulate(ciphertext []byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

type MLKEM1024Key struct{}

func (k *MLKEM1024Key) WithSeed(fn func(seed []byte) error) error { return nil }
func (k *MLKEM1024Key) Destroy() error                            { return nil }
func (k *MLKEM1024Key) EncapsulationKeyBytes() ([]byte, error)    { return nil, nil }

func (k *MLKEM1024Key) Decapsulate(ciphertext []byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

// MLDSASigner's Parameters returns crypto/mldsa.Parameters in the library;
// the stub returns a stand-in, since only the shape is compared and
// crypto/mldsa is not in every toolchain this fixture builds with.
type MLDSASigner struct{}

func (s *MLDSASigner) WithSeed(fn func(seed []byte) error) error { return nil }
func (s *MLDSASigner) Seal() error                               { return nil }
func (s *MLDSASigner) Unseal() error                             { return nil }
func (s *MLDSASigner) Destroy() error                            { return nil }
func (s *MLDSASigner) Public() crypto.PublicKey                  { return nil }
func (s *MLDSASigner) Equal(x crypto.PublicKey) bool             { return false }
func (s *MLDSASigner) Parameters() struct{}                      { return struct{}{} }

func (s *MLDSASigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

func (s *MLDSASigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

// Constructors and owned types for the strict fixtures. Every one hands the
// caller something with a Destroy to call: a concrete key, the Signer
// interface the parsers return, a locked Argon2 workspace.
type Option func()

func GenerateX25519Key(opts ...Option) (*X25519Key, error) { return &X25519Key{}, nil }

func ParsePrivateKey(data []byte, opts ...Option) (Signer, error) { return &Ed25519Signer{}, nil }

type Argon2Workspace struct{}

func (w *Argon2Workspace) Destroy() error { return nil }
func (w *Argon2Workspace) Size() int      { return 0 }

func NewArgon2Workspace(memory uint32, threads uint8, opts ...Option) (*Argon2Workspace, error) {
	return &Argon2Workspace{}, nil
}

// The remaining exported methods of the key types; see the note at the end of
// the secmem stub.
type OpenSSHPassphraseParams struct{}

func (s *Ed25519Signer) MarshalOpenSSHPrivateKeyWithPassphraseParams(comment string, passphrase []byte, p OpenSSHPassphraseParams) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (s *ECDSASigner) Equal(x crypto.PublicKey) bool { return false }
func (s *RSASigner) Equal(x crypto.PublicKey) bool   { return false }

func (s *Ed25519Signer) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) { return nil, nil }

func (s *Ed25519Signer) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (s *MLDSASigner) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) { return nil, nil }

func (s *MLDSASigner) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (k *MLKEM768Key) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) { return nil, nil }

func (k *MLKEM768Key) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (k *MLKEM1024Key) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) { return nil, nil }

func (k *MLKEM1024Key) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (k *X25519Key) MarshalPKCS8PrivateKey() (*secmem.SecureBuffer, error) { return nil, nil }

func (k *X25519Key) MarshalPKCS8PrivateKeyWithPassphrase(passphrase []byte) (*secmem.SecureBuffer, error) {
	return nil, nil
}

type PKCS8KDF int

const (
	PKCS8PBKDF2 PKCS8KDF = iota + 1
	PKCS8Scrypt
	PKCS8PBKDF2SHA512
)

type PKCS8PassphraseParams struct{ KDF PKCS8KDF }

func (s *Ed25519Signer) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (s *MLDSASigner) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (k *MLKEM768Key) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (k *MLKEM1024Key) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	return nil, nil
}

func (k *X25519Key) MarshalPKCS8PrivateKeyWithPassphraseParams(passphrase []byte, p PKCS8PassphraseParams) (*secmem.SecureBuffer, error) {
	return nil, nil
}

// Seal and Unseal, on every key type.
func (s *Ed25519Signer) Seal() error   { return nil }
func (s *Ed25519Signer) Unseal() error { return nil }
func (s *ECDSASigner) Seal() error     { return nil }
func (s *ECDSASigner) Unseal() error   { return nil }
func (s *RSASigner) Seal() error       { return nil }
func (s *RSASigner) Unseal() error     { return nil }
func (k *X25519Key) Seal() error       { return nil }
func (k *X25519Key) Unseal() error     { return nil }
func (k *MLKEM768Key) Seal() error     { return nil }
func (k *MLKEM768Key) Unseal() error   { return nil }
func (k *MLKEM1024Key) Seal() error    { return nil }
func (k *MLKEM1024Key) Unseal() error  { return nil }

// The reports and the redaction, on every key type.

func (s *Ed25519Signer) Capabilities() secmem.Capabilities { return secmem.Capabilities{} }
func (s Ed25519Signer) String() string                     { return "" }
func (s Ed25519Signer) GoString() string                   { return "" }
func (s Ed25519Signer) Format(f fmt.State, _ rune)         {}
func (s Ed25519Signer) LogValue() slog.Value               { return slog.Value{} }

func (s *ECDSASigner) Capabilities() secmem.Capabilities { return secmem.Capabilities{} }
func (s ECDSASigner) String() string                     { return "" }
func (s ECDSASigner) GoString() string                   { return "" }
func (s ECDSASigner) Format(f fmt.State, _ rune)         {}
func (s ECDSASigner) LogValue() slog.Value               { return slog.Value{} }

func (s *RSASigner) Capabilities() secmem.Capabilities { return secmem.Capabilities{} }
func (s RSASigner) String() string                     { return "" }
func (s RSASigner) GoString() string                   { return "" }
func (s RSASigner) Format(f fmt.State, _ rune)         {}
func (s RSASigner) LogValue() slog.Value               { return slog.Value{} }

func (k *X25519Key) Capabilities() secmem.Capabilities { return secmem.Capabilities{} }
func (k X25519Key) String() string                     { return "" }
func (k X25519Key) GoString() string                   { return "" }
func (k X25519Key) Format(f fmt.State, _ rune)         {}
func (k X25519Key) LogValue() slog.Value               { return slog.Value{} }

func (k *MLKEM768Key) Capabilities() secmem.Capabilities { return secmem.Capabilities{} }
func (k MLKEM768Key) String() string                     { return "" }
func (k MLKEM768Key) GoString() string                   { return "" }
func (k MLKEM768Key) Format(f fmt.State, _ rune)         {}
func (k MLKEM768Key) LogValue() slog.Value               { return slog.Value{} }

func (k *MLKEM1024Key) Capabilities() secmem.Capabilities { return secmem.Capabilities{} }
func (k MLKEM1024Key) String() string                     { return "" }
func (k MLKEM1024Key) GoString() string                   { return "" }
func (k MLKEM1024Key) Format(f fmt.State, _ rune)         {}
func (k MLKEM1024Key) LogValue() slog.Value               { return slog.Value{} }

func (s *MLDSASigner) Capabilities() secmem.Capabilities { return secmem.Capabilities{} }
func (s MLDSASigner) String() string                     { return "" }
func (s MLDSASigner) GoString() string                   { return "" }
func (s MLDSASigner) Format(f fmt.State, _ rune)         {}
func (s MLDSASigner) LogValue() slog.Value               { return slog.Value{} }

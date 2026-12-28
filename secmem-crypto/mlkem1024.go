// mlkem1024.go provides MLKEM1024Key, a post-quantum ML-KEM-1024 (FIPS 203)
// decapsulation key whose seed lives in a SecureBuffer and which leaves
// nothing it derives on the heap.

package secmemcrypto

import (
	"crypto/mlkem"
	"fmt"

	"github.com/deadpoets/secmem"

	kem "github.com/deadpoets/secmem/secmem-crypto/internal/mlkem"
)

// MLKEM1024Key is an ML-KEM-1024 (FIPS 203) decapsulation key whose 64-byte
// seed is held in a [secmem.SecureBuffer]. It is the parameter set CNSA 2.0
// (US national security systems) names. Using it does not make a system
// compliant, and this type is not a validated module. [MLKEM768Key] is the
// usual general-purpose one, and its documentation applies here too: only the
// seed is kept between operations, nothing secret is put on the heap, and
// decapsulation is performed by a copy of the standard library's code that is
// outside Go's FIPS 140-3 module, so the constructors return [ErrFIPSMode] in
// FIPS 140-3 mode unless given [AllowOutsideFIPSModule]. [Encapsulate1024] does
// use the standard library.
//
// Concurrent Decapsulate calls are safe. A key that nothing refers to any more
// is wiped and released by the garbage collector: see [Signer].
//
// Suite: CNSA 2.0. NIST-approved. Quantum-resistant.
type MLKEM1024Key struct {
	seedBuf *secmem.SecureBuffer
	ek      []byte        // public encapsulation key, captured at construction
	buf     bufferOptions // for the buffers Decapsulate and the Marshal methods allocate
}

// GenerateMLKEM1024Key generates a fresh 64-byte ML-KEM-1024 seed directly
// into a new SecureBuffer using crypto/rand. With the default
// [crypto/rand.Reader] the seed is never materialized on the Go heap; see
// [GenerateEd25519Signer] for the caveat about a replaced Reader.
//
// To persist the generated key, use [MLKEM1024Key.MarshalPKCS8PrivateKey] or
// [MLKEM1024Key.WithSeed]. opts may carry
// [BufferOptions] for the seed's buffer and those Decapsulate returns.
func GenerateMLKEM1024Key(opts ...Option) (*MLKEM1024Key, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: generate ML-KEM-1024 key"); err != nil {
		return nil, err
	}
	seedBuf, ek, err := mlkem1024.generate(o.buf)
	if err != nil {
		return nil, err
	}
	return &MLKEM1024Key{seedBuf: seedBuf, ek: ek, buf: o.buf}, nil
}

// NewMLKEM1024Key wraps an existing 64-byte ML-KEM-1024 seed already held in
// a SecureBuffer. The seed does not record its parameter set: the same 64
// bytes give an unrelated key as ML-KEM-768. It is expanded once, to capture
// the public encapsulation key, and the expansion is wiped. On success, the
// MLKEM1024Key owns seedBuf — call [MLKEM1024Key.Destroy] to release it. On
// failure, ownership is not transferred.
func NewMLKEM1024Key(seedBuf *secmem.SecureBuffer, opts ...Option) (*MLKEM1024Key, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: new ML-KEM-1024 key"); err != nil {
		return nil, err
	}
	ek, err := mlkem1024.publicKey(seedBuf)
	if err != nil {
		return nil, err
	}
	return &MLKEM1024Key{seedBuf: seedBuf, ek: ek, buf: o.buf}, nil
}

// EncapsulationKeyBytes returns a copy of the 1568-byte public ML-KEM-1024
// encapsulation key, which a peer uses to produce ciphertexts (see
// [Encapsulate1024]). It is not secret. It was computed once at
// construction, so it keeps working after Destroy and while the seed is
// sealed, and touches no secret material. Returns an error only on a nil or
// zero-value receiver.
func (k *MLKEM1024Key) EncapsulationKeyBytes() ([]byte, error) {
	if k == nil || k.ek == nil {
		return nil, fmt.Errorf("secmemcrypto: encapsulation key: %w", secmem.ErrDestroyed)
	}
	out := make([]byte, len(k.ek))
	copy(out, k.ek)
	return out, nil
}

// Decapsulate recovers the shared key from a 1568-byte ciphertext produced
// against this key's encapsulation key, returning it in a new SecureBuffer
// (the caller owns and must Destroy it). It errors if the ciphertext has the
// wrong length, or if this key is destroyed or sealed.
//
// A nil error is not evidence that the ciphertext was made for this key: as
// with [MLKEM768Key.Decapsulate], one that was corrupted, forged or meant for
// another key gives a different, pseudorandom shared key (FIPS 203's implicit
// rejection). Confirming that both sides hold the same key is the protocol's
// job.
func (k *MLKEM1024Key) Decapsulate(ciphertext []byte) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, fmt.Errorf("secmemcrypto: decapsulate: %w", secmem.ErrDestroyed)
	}
	return mlkem1024.decapsulate(k.seedBuf, k.buf, ciphertext)
}

// Encapsulate1024 is [Encapsulate768] for ML-KEM-1024: given a peer's 1568-byte
// encapsulation key (from their [MLKEM1024Key.EncapsulationKeyBytes]), it
// returns a ciphertext to send to that peer and the fresh shared secret in a
// new SecureBuffer (the caller owns and must Destroy it). It runs the
// standard library's encapsulation, wipes what that returns on the heap, and
// is not refused on a legacy build. opts may carry [BufferOptions] for the
// shared secret's buffer.
//
// Suite: CNSA 2.0. NIST-approved. Quantum-resistant.
func Encapsulate1024(encapsulationKey []byte, opts ...Option) (ciphertext []byte, sharedSecret *secmem.SecureBuffer, err error) {
	ek, err := mlkem.NewEncapsulationKey1024(encapsulationKey)
	if err != nil {
		return nil, nil, fmt.Errorf("secmemcrypto: encapsulate: %w", err)
	}
	return encapsulateInto(resolveOptions(opts).buf, func() ([]byte, []byte, error) {
		shared, ct := ek.Encapsulate()
		return shared, ct, nil
	})
}

// WithSeed borrows the 64-byte seed for the duration of fn — the deliberate
// egress point for persisting a generated key. The slice is valid ONLY
// inside fn and must not be retained. Returns an error wrapping
// [secmem.ErrDestroyed] or [secmem.ErrSealed] when the seed is no longer
// accessible.
func (k *MLKEM1024Key) WithSeed(fn func(seed []byte) error) error {
	if k == nil || k.seedBuf == nil {
		return fmt.Errorf("secmemcrypto: with seed: %w", secmem.ErrDestroyed)
	}
	return k.seedBuf.WithBytesErr(fn)
}

// Seal closes the key while it is idle, as [secmem.SecureBuffer.Seal] does a
// buffer: until [MLKEM1024Key.Unseal], Decapsulate, WithSeed and the Marshal
// methods return an error wrapping [secmem.ErrSealed]. EncapsulationKeyBytes
// keeps working. It waits for an operation in progress. Idempotent. See
// [Signer], "Sealing an idle key".
func (k *MLKEM1024Key) Seal() error {
	if k == nil {
		return sealKey(nil)
	}
	return sealKey(k.seedBuf)
}

// Unseal reverses [MLKEM1024Key.Seal]. On an error the key stays sealed; a key
// whose contents changed while it was sealed fails with [secmem.ErrIntegrity].
// Idempotent.
func (k *MLKEM1024Key) Unseal() error {
	if k == nil {
		return unsealKey(nil)
	}
	return unsealKey(k.seedBuf)
}

// Destroy wipes and releases the underlying seed buffer. Destroy is
// idempotent and nil-receiver safe. EncapsulationKeyBytes keeps working
// afterwards, since the encapsulation key is not secret.
func (k *MLKEM1024Key) Destroy() error {
	if k == nil {
		return nil
	}
	return k.seedBuf.Destroy()
}

var mlkem1024 = mlkemSet{
	ekSize: kem.EncapsulationKeySize1024,
	ctSize: kem.CiphertextSize1024,
	dkSize: kem.ExpandedSize1024,
	expand: expandMLKEM1024,
	decap:  decapMLKEM1024,
	match:  matchMLKEM1024,
	wrap: func(seedBuf *secmem.SecureBuffer, ek []byte, b bufferOptions) DecapsulationKey {
		return &MLKEM1024Key{seedBuf: seedBuf, ek: ek, buf: b}
	},
}

//go:noinline
func expandMLKEM1024(ek []byte, seed *[kem.SeedSize]byte) []byte {
	var dk kem.DecapsulationKey1024
	dk.Expand(seed)
	return dk.AppendEncapsulationKey(ek) // public — not secret
}

//go:noinline
func decapMLKEM1024(shared *[kem.SharedKeySize]byte, seed *[kem.SeedSize]byte, c []byte) {
	var dk kem.DecapsulationKey1024
	dk.Expand(seed)
	dk.Decapsulate(shared, (*[kem.CiphertextSize1024]byte)(c))
}

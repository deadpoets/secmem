// mlkem1024.go provides MLKEM1024Key, a post-quantum ML-KEM-1024 (FIPS 203)
// decapsulation key whose seed lives in a SecureBuffer and which leaves
// nothing it derives on the heap.

package secmemcrypto

import (
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/deadpoets/secmem"

	kem "github.com/deadpoets/secmem/secmem-crypto/internal/mlkem"
)

// MLKEM1024Key is an ML-KEM-1024 (FIPS 203) decapsulation key whose 64-byte
// seed is held in a [secmem.SecureBuffer]. It is the parameter set CNSA 2.0
// (US national security systems) requires; [MLKEM768Key] is the usual
// general-purpose one. As there, only the seed is kept between operations:
// Decapsulate expands it into the full key, uses that and wipes it.
//
// # What it leaves behind
//
// Nothing that gives the key or a shared key away is put on the heap, so
// unlike [MLKEM768Key] this type is not refused on a legacy build and
// [AllowHeapTransients] has no effect on it. The expanded key, the message
// decapsulation recovers and every hash state and polynomial are on the
// stack, and the shared key is written straight into the buffer Decapsulate
// returns. The stack they use is wiped before and after, and on a build
// without GOEXPERIMENT=runtimesecret the work runs on a goroutine of its own
// whose stack the collector cannot move, and so cannot free unwiped, while it
// holds a secret.
//
// What remains is the platform's: where [secmem.Capabilities] reports
// AsyncPreemptSuppressed false (Windows, for one), an asynchronous preemption
// inside the window can save registers to memory nothing here reaches.
//
// # Not Go's FIPS 140-3 module
//
// crypto/mlkem returns the recovered message as a heap slice of its own that
// nothing outside the standard library can wipe; with the public key it gives
// that ciphertext's shared key. This type therefore does not call it:
// internal/mlkem carries the standard library's key expansion and
// decapsulation, changed only to keep that message on the stack; see its
// doc.go. The arithmetic is the same code, checked against the standard
// library's, but it is outside the module Go submits for FIPS 140-3
// validation. Where a validated module must perform the decapsulation, use
// [crypto/mlkem] itself. [Encapsulate1024] does use the standard library.
//
// Concurrent Decapsulate calls are safe.
type MLKEM1024Key struct {
	seedBuf *secmem.SecureBuffer
	ek      []byte        // public encapsulation key, captured at construction
	buf     bufferOptions // for the buffer each Decapsulate allocates
}

// GenerateMLKEM1024Key generates a fresh 64-byte ML-KEM-1024 seed directly
// into a new SecureBuffer using crypto/rand. With the default
// [crypto/rand.Reader] the seed is never materialized on the Go heap; see
// [GenerateEd25519Signer] for the caveat about a replaced Reader.
//
// To persist the generated key, use [MLKEM1024Key.WithSeed]. opts may carry
// [BufferOptions] for the seed's buffer and those Decapsulate returns.
func GenerateMLKEM1024Key(opts ...Option) (*MLKEM1024Key, error) {
	o := resolveOptions(opts)
	buf, err := o.buf.newEmptyBuffer(kem.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: allocate seed buffer: %w", err)
	}
	if err := buf.WithBytesErr(func(seed []byte) error {
		_, e := io.ReadFull(rand.Reader, seed)
		return e
	}); err != nil {
		_ = buf.Destroy()
		return nil, fmt.Errorf("secmemcrypto: generate seed: %w", err)
	}
	k, err := newMLKEM1024Key(buf, o.buf)
	if err != nil {
		_ = buf.Destroy()
		return nil, err
	}
	return k, nil
}

// NewMLKEM1024Key wraps an existing 64-byte ML-KEM-1024 seed already held in
// a SecureBuffer. The seed does not record its parameter set: the same 64
// bytes give an unrelated key as ML-KEM-768. It is expanded once, to capture
// the public encapsulation key, and the expansion is wiped. On success, the
// MLKEM1024Key owns seedBuf — call [MLKEM1024Key.Destroy] to release it. On
// failure, ownership is not transferred.
func NewMLKEM1024Key(seedBuf *secmem.SecureBuffer, opts ...Option) (*MLKEM1024Key, error) {
	return newMLKEM1024Key(seedBuf, resolveOptions(opts).buf)
}

func newMLKEM1024Key(seedBuf *secmem.SecureBuffer, b bufferOptions) (*MLKEM1024Key, error) {
	if seedBuf == nil {
		return nil, errors.New("secmemcrypto: nil SecureBuffer")
	}
	if seedBuf.IsDestroyed() {
		return nil, fmt.Errorf("secmemcrypto: new ML-KEM key: %w", secmem.ErrDestroyed)
	}
	if n := seedBuf.Len(); n != kem.SeedSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrBadSeedLength, n, kem.SeedSize)
	}
	ek := make([]byte, 0, kem.EncapsulationKeySize1024)
	err := runHeld(func() error {
		return seedBuf.WithBytesErr(func(seed []byte) error {
			ek = mlkem1024PublicHere(ek, (*[kem.SeedSize]byte)(seed))
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: new ML-KEM key: %w", err)
	}
	return &MLKEM1024Key{seedBuf: seedBuf, ek: ek, buf: b}, nil
}

// mlkem1024PublicHere appends the encapsulation key seed expands to, between
// two wipes of the stack the expansion uses; runHeld supplies a stack it is
// safe on.
//
//go:noinline
func mlkem1024PublicHere(ek []byte, seed *[kem.SeedSize]byte) []byte {
	wipeWideBand()
	defer wipeWideBand()
	return mlkem1024Public(ek, seed)
}

// mlkem1024Public is a function of its own, never inlined, so that the
// expanded key is in a frame below mlkem1024PublicHere's, where the band is.
//
//go:noinline
func mlkem1024Public(ek []byte, seed *[kem.SeedSize]byte) []byte {
	var dk kem.DecapsulationKey1024
	dk.Expand(seed)
	return dk.AppendEncapsulationKey(ek) // public — not secret
}

// EncapsulationKeyBytes returns a copy of the 1568-byte public ML-KEM-1024
// encapsulation key, which a peer uses to produce ciphertexts (see
// [Encapsulate1024]). It is not secret. It was computed once at
// construction, so it keeps working after Destroy and while the seed is
// sealed, and touches no secret material. Returns an error only on a nil
// receiver.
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
	if k == nil || k.seedBuf == nil || k.seedBuf.IsDestroyed() {
		return nil, fmt.Errorf("secmemcrypto: decapsulate: %w", secmem.ErrDestroyed)
	}
	if k.seedBuf.IsSealed() {
		return nil, fmt.Errorf("secmemcrypto: decapsulate: %w", secmem.ErrSealed)
	}
	if n := len(ciphertext); n != kem.CiphertextSize1024 {
		return nil, fmt.Errorf("secmemcrypto: decapsulate: ciphertext is %d bytes, want %d", n, kem.CiphertextSize1024)
	}
	out, err := k.buf.newEmptyBuffer(kem.SharedKeySize)
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: allocate shared key buffer: %w", err)
	}
	if err := runHeld(func() error { return k.decapsulateInto(out, ciphertext) }); err != nil {
		_ = out.Destroy()
		return nil, fmt.Errorf("secmemcrypto: decapsulate: %w", err)
	}
	return out, nil
}

// decapsulateInto decapsulates into out on the current goroutine's stack;
// runHeld supplies one it is safe on. ciphertext has the right length.
func (k *MLKEM1024Key) decapsulateInto(out *secmem.SecureBuffer, ciphertext []byte) error {
	return k.seedBuf.WithBytesErr(func(seed []byte) error {
		return out.WithBytesErr(func(shared []byte) error {
			mlkem1024DecapsulateHere((*[kem.SharedKeySize]byte)(shared), (*[kem.SeedSize]byte)(seed), (*[kem.CiphertextSize1024]byte)(ciphertext))
			return nil
		})
	})
}

// mlkem1024DecapsulateHere writes the shared key for c to shared, between two
// wipes of the stack the work uses.
//
//go:noinline
func mlkem1024DecapsulateHere(shared *[kem.SharedKeySize]byte, seed *[kem.SeedSize]byte, c *[kem.CiphertextSize1024]byte) {
	wipeWideBand()
	defer wipeWideBand()
	mlkem1024Decapsulate(shared, seed, c)
}

// mlkem1024Decapsulate is never inlined for the reason mlkem1024Public is
// not.
//
//go:noinline
func mlkem1024Decapsulate(shared *[kem.SharedKeySize]byte, seed *[kem.SeedSize]byte, c *[kem.CiphertextSize1024]byte) {
	var dk kem.DecapsulationKey1024
	dk.Expand(seed)
	dk.Decapsulate(shared, c)
}

// Encapsulate1024 is [Encapsulate] for ML-KEM-1024: given a peer's 1568-byte
// encapsulation key (from their [MLKEM1024Key.EncapsulationKeyBytes]), it
// returns a ciphertext to send to that peer and the fresh shared secret in a
// new SecureBuffer (the caller owns and must Destroy it). It runs the
// standard library's encapsulation, wipes what that returns on the heap, and
// is not refused on a legacy build. opts may carry [BufferOptions] for the
// shared secret's buffer.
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

// Destroy wipes and releases the underlying seed buffer. Destroy is
// idempotent and nil-receiver safe. EncapsulationKeyBytes keeps working
// afterwards, since the encapsulation key is not secret.
func (k *MLKEM1024Key) Destroy() error {
	if k == nil {
		return nil
	}
	return k.seedBuf.Destroy()
}

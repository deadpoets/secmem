// mlkem.go provides MLKEM768Key, a post-quantum ML-KEM-768 (FIPS 203)
// decapsulation key whose seed lives in a SecureBuffer and which leaves
// nothing it derives on the heap, and the code it shares with MLKEM1024Key.

package secmemcrypto

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"unsafe"

	"github.com/deadpoets/secmem"

	kem "github.com/deadpoets/secmem/secmem-crypto/internal/mlkem"
)

// MLKEM768Key is an ML-KEM-768 (FIPS 203, the NIST post-quantum key
// encapsulation mechanism) decapsulation key whose 64-byte seed is held in
// a [secmem.SecureBuffer]. Only the seed is kept between operations:
// Decapsulate expands it into the full key, uses that and wipes it.
//
// Post-quantum posture: this hardens the at-rest custody of a KEM secret.
// The urgent PQ threat — "harvest now, decrypt later" against recorded
// traffic — is addressed at the transport layer (Go's crypto/tls already
// defaults to the X25519MLKEM768 hybrid key exchange); this type is for
// applications that hold a long-lived ML-KEM decapsulation secret and want
// it off the garbage-collected heap at rest.
//
// # What it leaves behind
//
// Nothing that gives the key or a shared key away is put on the heap, so
// this type is not refused on a legacy build and [AllowHeapTransients] has no
// effect on it. The expanded key, the message decapsulation recovers and
// every hash state and polynomial are on the stack, and the shared key is
// written straight into the buffer Decapsulate returns. The stack they use is
// wiped before and after, and on a build without GOEXPERIMENT=runtimesecret
// the work runs on a goroutine of its own whose stack the collector cannot
// move, and so cannot free unwiped, while it holds a secret.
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
// [crypto/mlkem] itself in a program built with GOFIPS140=certified or a
// validated version. In FIPS 140-3 mode the constructors return [ErrFIPSMode]
// unless given [AllowOutsideFIPSModule]. [Encapsulate768] does use the standard
// library.
//
// It is not a [crypto.Decapsulator] either, and so not a key crypto/hpke
// takes: that interface returns the shared key as a heap slice.
//
// Concurrent Decapsulate calls are safe. A key that nothing refers to any more
// is wiped and released by the garbage collector: see [Signer].
//
// Suite: not CNSA. NIST-approved. Quantum-resistant. For CNSA 2.0 use [MLKEM1024Key].
type MLKEM768Key struct {
	seedBuf *secmem.SecureBuffer
	ek      []byte        // public encapsulation key, captured at construction
	buf     bufferOptions // for the buffers Decapsulate and the Marshal methods allocate
}

// GenerateMLKEM768Key generates a fresh 64-byte ML-KEM-768 seed directly
// into a new SecureBuffer using crypto/rand. With the default
// [crypto/rand.Reader] the seed is never materialized on the Go heap; see
// [GenerateEd25519Signer] for the caveat about a replaced Reader.
//
// To persist the generated key, use [MLKEM768Key.MarshalPKCS8PrivateKey] or
// [MLKEM768Key.WithSeed]. opts may carry
// [BufferOptions] for the seed's buffer and those Decapsulate returns.
func GenerateMLKEM768Key(opts ...Option) (*MLKEM768Key, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: generate ML-KEM-768 key"); err != nil {
		return nil, err
	}
	seedBuf, ek, err := mlkem768.generate(o.buf)
	if err != nil {
		return nil, err
	}
	return &MLKEM768Key{seedBuf: seedBuf, ek: ek, buf: o.buf}, nil
}

// NewMLKEM768Key wraps an existing 64-byte ML-KEM-768 seed already held in a
// SecureBuffer. The seed is expanded once, to capture the public
// encapsulation key, and the expansion is wiped. On success, the MLKEM768Key
// owns seedBuf — call [MLKEM768Key.Destroy] to release it. On failure,
// ownership is not transferred.
func NewMLKEM768Key(seedBuf *secmem.SecureBuffer, opts ...Option) (*MLKEM768Key, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: new ML-KEM-768 key"); err != nil {
		return nil, err
	}
	ek, err := mlkem768.publicKey(seedBuf)
	if err != nil {
		return nil, err
	}
	return &MLKEM768Key{seedBuf: seedBuf, ek: ek, buf: o.buf}, nil
}

// EncapsulationKeyBytes returns a copy of the 1184-byte public ML-KEM-768
// encapsulation key, which a peer uses to produce ciphertexts (see
// [Encapsulate768]). It is not secret. It was computed once at construction,
// so — like [Ed25519Signer.Public] — it keeps working after Destroy and
// while the seed is sealed, and touches no secret material. Returns an
// error only on a nil or zero-value receiver.
func (k *MLKEM768Key) EncapsulationKeyBytes() ([]byte, error) {
	if k == nil || k.ek == nil {
		return nil, fmt.Errorf("secmemcrypto: encapsulation key: %w", secmem.ErrDestroyed)
	}
	out := make([]byte, len(k.ek))
	copy(out, k.ek)
	return out, nil
}

// Decapsulate recovers the shared key from a 1088-byte ciphertext produced
// against this key's encapsulation key, returning it in a new SecureBuffer
// (the caller owns and must Destroy it). It errors if the ciphertext has the
// wrong length, or if this key is destroyed or sealed.
//
// A nil error is not evidence that the ciphertext was made for this key. A
// ciphertext of the right length that was corrupted, forged, or encapsulated
// to another key decapsulates without error to a different, pseudorandom
// shared key: FIPS 203's implicit rejection, which exists so that the
// failure cannot be observed. Whether both sides hold the same key is for
// the protocol to confirm — a MAC or an AEAD under the derived key fails on
// the first message — not for this error.
func (k *MLKEM768Key) Decapsulate(ciphertext []byte) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, fmt.Errorf("secmemcrypto: decapsulate: %w", secmem.ErrDestroyed)
	}
	return mlkem768.decapsulate(k.seedBuf, k.buf, ciphertext)
}

// Encapsulate768 is the sender-side mirror of [MLKEM768Key.Decapsulate]:
// given a peer's 1184-byte encapsulation key (from their
// [MLKEM768Key.EncapsulationKeyBytes]), it produces a ciphertext to send to
// that peer and the freshly generated shared secret, returned in a new
// SecureBuffer (the caller owns and must Destroy it). The ciphertext is
// public; the shared secret is not.
//
// crypto/mlkem's Encapsulate returns the shared key as a plain heap []byte,
// the first half of a 64-byte slice whose second half is the encryption
// randomness, which recovers the shared key from the public ciphertext. This
// copies the shared key into protected memory and wipes the whole slice
// inside a Scrub window. The random message m and the SHA3 digest that
// absorbs it stay on the stack in go1.26, which is wiped and which the
// collector does not move meanwhile, as for the key types, and the residue
// test finds none of m, the shared key or the randomness outside locked
// memory on either kind of build, so Encapsulate768 is not refused on a legacy
// build. It does not require (and has no access to) a decapsulation key,
// which is why it is a free function rather than a method — and why it takes
// opts itself: they may carry [BufferOptions] for the shared secret's buffer.
//
// Suite: not CNSA. NIST-approved. Quantum-resistant. For CNSA 2.0 use [Encapsulate1024].
func Encapsulate768(encapsulationKey []byte, opts ...Option) (ciphertext []byte, sharedSecret *secmem.SecureBuffer, err error) {
	ek, err := mlkem.NewEncapsulationKey768(encapsulationKey)
	if err != nil {
		return nil, nil, fmt.Errorf("secmemcrypto: encapsulate: %w", err)
	}
	return encapsulateInto(resolveOptions(opts).buf, func() ([]byte, []byte, error) {
		shared, ct := ek.Encapsulate()
		return shared, ct, nil
	})
}

// encapsulateInto runs kem on a stack the collector will not move (runHeld),
// between two wipes of it, copies the shared key it returns into a new buffer
// and wipes the heap slice it came in — to its capacity, not its length. In
// go1.26 crypto/mlkem returns the shared key as the first half of
// G = SHA3-512(m || H(ek)), a 64-byte heap slice whose second half is the
// encryption randomness r; r and the public ciphertext give m back, and m the
// shared key, so a wipe of the first 32 bytes left the shared key recoverable.
// The residue test drives this function with crypto/mlkem/mlkemtest's
// derandomized encapsulation, which reaches the same kemEncaps, so the scan
// knows m.
func encapsulateInto(b bufferOptions, kem func() (shared, ct []byte, err error)) (ciphertext []byte, sharedSecret *secmem.SecureBuffer, err error) {
	out, err := b.newEmptyBuffer(mlkem.SharedKeySize)
	if err != nil {
		return nil, nil, fmt.Errorf("secmemcrypto: allocate shared key buffer: %w", err)
	}
	var ct []byte
	err = runHeld(func() error {
		var e error
		ct, e = encapsulateWiped(out, kem)
		return e
	})
	if err != nil {
		_ = out.Destroy()
		return nil, nil, fmt.Errorf("secmemcrypto: encapsulate: %w", err)
	}
	return ct, out, nil
}

// encapsulateWiped is encapsulateHere between two wipes of the stack it uses.
//
//go:noinline
func encapsulateWiped(out *secmem.SecureBuffer, kem func() (shared, ct []byte, err error)) (ct []byte, err error) {
	wipeWideBand()
	defer wipeWideBand()
	return encapsulateHere(out, kem)
}

//go:noinline
func encapsulateHere(out *secmem.SecureBuffer, kem func() (shared, ct []byte, err error)) (ct []byte, err error) {
	shared, ct, err := kem()
	if err != nil {
		return nil, err
	}
	err = out.WithBytesErr(func(dst []byte) error {
		copy(dst, shared)
		return nil
	})
	secmem.SecureWipe(sharedKeyBacking(shared, ct))
	return ct, err
}

// sharedKeyBacking is shared extended to its capacity, which in go1.26 also
// covers the encryption randomness — unless that range would reach into ct,
// which the caller is about to return, in which case it is shared alone.
func sharedKeyBacking(shared, ct []byte) []byte {
	full := shared[:cap(shared)]
	if len(full) == 0 || cap(ct) == 0 {
		return full
	}
	//nolint:gosec // G103: addresses compared for overlap only; nothing is dereferenced.
	fs := uintptr(unsafe.Pointer(unsafe.SliceData(full)))
	//nolint:gosec // G103: as above.
	cs := uintptr(unsafe.Pointer(unsafe.SliceData(ct)))
	if fs < cs+uintptr(cap(ct)) && cs < fs+uintptr(len(full)) {
		return shared
	}
	return full
}

// WithSeed borrows the 64-byte seed for the duration of fn — the deliberate
// egress point for persisting a generated key. The slice is valid ONLY
// inside fn and must not be retained. Returns an error wrapping
// [secmem.ErrDestroyed] or [secmem.ErrSealed] when the seed is no longer
// accessible.
func (k *MLKEM768Key) WithSeed(fn func(seed []byte) error) error {
	if k == nil || k.seedBuf == nil {
		return fmt.Errorf("secmemcrypto: with seed: %w", secmem.ErrDestroyed)
	}
	return k.seedBuf.WithBytesErr(fn)
}

// Seal closes the key while it is idle, as [secmem.SecureBuffer.Seal] does a
// buffer: until [MLKEM768Key.Unseal], Decapsulate, WithSeed and the Marshal
// methods return an error wrapping [secmem.ErrSealed]. EncapsulationKeyBytes
// keeps working. It waits for an operation in progress. Idempotent. See
// [Signer], "Sealing an idle key".
func (k *MLKEM768Key) Seal() error {
	if k == nil {
		return sealKey(nil)
	}
	return sealKey(k.seedBuf)
}

// Unseal reverses [MLKEM768Key.Seal]. On an error the key stays sealed; a key
// whose contents changed while it was sealed fails with [secmem.ErrIntegrity].
// Idempotent.
func (k *MLKEM768Key) Unseal() error {
	if k == nil {
		return unsealKey(nil)
	}
	return unsealKey(k.seedBuf)
}

// Destroy wipes and releases the underlying seed buffer. Destroy is
// idempotent and nil-receiver safe. EncapsulationKeyBytes keeps working
// afterwards, since the encapsulation key is not secret.
func (k *MLKEM768Key) Destroy() error {
	if k == nil {
		return nil
	}
	return k.seedBuf.Destroy()
}

// mlkemSet is one parameter set: the sizes of its public values, and
// internal/mlkem's work on it. expand, decap and match put the expanded key and
// everything derived from it on the stack below their caller, for expandWiped,
// decapWiped and matchWiped to clean. They must not be inlined, not even by a
// profile-guided build of an application (hence go:noinline, although they are
// called through a variable): the expanded key would move up into the caller's
// frame, above the band.
type mlkemSet struct {
	ekSize, ctSize int
	dkSize         int // of the expanded key a file may hold beside the seed
	expand         func(ek []byte, seed *[kem.SeedSize]byte) []byte
	decap          func(shared *[kem.SharedKeySize]byte, seed *[kem.SeedSize]byte, c []byte)
	match          func(seed *[kem.SeedSize]byte, dk []byte) bool
	wrap           func(seedBuf *secmem.SecureBuffer, ek []byte, b bufferOptions) DecapsulationKey
}

var mlkem768 = mlkemSet{
	ekSize: kem.EncapsulationKeySize768,
	ctSize: kem.CiphertextSize768,
	dkSize: kem.ExpandedSize768,
	expand: expandMLKEM768,
	decap:  decapMLKEM768,
	match:  matchMLKEM768,
	wrap: func(seedBuf *secmem.SecureBuffer, ek []byte, b bufferOptions) DecapsulationKey {
		return &MLKEM768Key{seedBuf: seedBuf, ek: ek, buf: b}
	},
}

//go:noinline
func expandMLKEM768(ek []byte, seed *[kem.SeedSize]byte) []byte {
	var dk kem.DecapsulationKey768
	dk.Expand(seed)
	return dk.AppendEncapsulationKey(ek) // public — not secret
}

//go:noinline
func decapMLKEM768(shared *[kem.SharedKeySize]byte, seed *[kem.SeedSize]byte, c []byte) {
	var dk kem.DecapsulationKey768
	dk.Expand(seed)
	dk.Decapsulate(shared, (*[kem.CiphertextSize768]byte)(c))
}

// generate returns a new random seed in a buffer and the encapsulation key it
// expands to.
func (p *mlkemSet) generate(b bufferOptions) (*secmem.SecureBuffer, []byte, error) {
	buf, err := b.newEmptyBuffer(kem.SeedSize)
	if err != nil {
		return nil, nil, fmt.Errorf("secmemcrypto: allocate seed buffer: %w", err)
	}
	if err := buf.WithBytesErr(func(seed []byte) error {
		_, e := io.ReadFull(rand.Reader, seed)
		return e
	}); err != nil {
		_ = buf.Destroy()
		return nil, nil, fmt.Errorf("secmemcrypto: generate seed: %w", err)
	}
	ek, err := p.publicKey(buf)
	if err != nil {
		_ = buf.Destroy()
		return nil, nil, err
	}
	return buf, ek, nil
}

// publicKey checks seedBuf and returns the encapsulation key it expands to.
func (p *mlkemSet) publicKey(seedBuf *secmem.SecureBuffer) ([]byte, error) {
	if seedBuf == nil {
		return nil, errors.New("secmemcrypto: nil SecureBuffer")
	}
	if seedBuf.IsDestroyed() {
		return nil, fmt.Errorf("secmemcrypto: new ML-KEM key: %w", secmem.ErrDestroyed)
	}
	if n := seedBuf.Len(); n != kem.SeedSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrBadSeedLength, n, kem.SeedSize)
	}
	ek := make([]byte, 0, p.ekSize)
	err := runHeld(func() error {
		return seedBuf.WithBytesErr(func(seed []byte) error {
			ek = p.expandWiped(ek, (*[kem.SeedSize]byte)(seed))
			return nil
		})
	})
	if err != nil {
		return nil, onePrefix("secmemcrypto: new ML-KEM key", err)
	}
	return ek, nil
}

// decapsulate returns the shared key for ciphertext in a new buffer.
func (p *mlkemSet) decapsulate(seedBuf *secmem.SecureBuffer, b bufferOptions, ciphertext []byte) (*secmem.SecureBuffer, error) {
	if seedBuf == nil || seedBuf.IsDestroyed() {
		return nil, fmt.Errorf("secmemcrypto: decapsulate: %w", secmem.ErrDestroyed)
	}
	if seedBuf.IsSealed() {
		return nil, fmt.Errorf("secmemcrypto: decapsulate: %w", secmem.ErrSealed)
	}
	if n := len(ciphertext); n != p.ctSize {
		return nil, fmt.Errorf("secmemcrypto: decapsulate: ciphertext is %d bytes, want %d", n, p.ctSize)
	}
	// Decapsulation reads the ciphertext three times: to decrypt, to derive the
	// rejection key and to compare. Taking a copy (it is public) means a caller
	// whose slice changes meanwhile cannot have one ciphertext decrypted and
	// another compared.
	ct := bytes.Clone(ciphertext)
	out, err := b.newEmptyBuffer(kem.SharedKeySize)
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: allocate shared key buffer: %w", err)
	}
	if err := runHeld(func() error { return p.decapsulateInto(out, seedBuf, ct) }); err != nil {
		_ = out.Destroy()
		return nil, onePrefix("secmemcrypto: decapsulate", err)
	}
	return out, nil
}

// decapsulateInto decapsulates into out on the current goroutine's stack;
// runHeld supplies one it is safe on. ciphertext has the right length.
func (p *mlkemSet) decapsulateInto(out, seedBuf *secmem.SecureBuffer, ciphertext []byte) error {
	return seedBuf.WithBytesErr(func(seed []byte) error {
		return out.WithBytesErr(func(shared []byte) error {
			p.decapWiped((*[kem.SharedKeySize]byte)(shared), (*[kem.SeedSize]byte)(seed), ciphertext)
			return nil
		})
	})
}

// expandWiped is p.expand between two wipes of the stack it uses. Not inlined,
// so that the work and the band start at the same depth.
//
//go:noinline
func (p *mlkemSet) expandWiped(ek []byte, seed *[kem.SeedSize]byte) []byte {
	wipeWideBand()
	defer wipeWideBand()
	return p.expand(ek, seed)
}

// decapWiped is expandWiped for p.decap.
//
//go:noinline
func (p *mlkemSet) decapWiped(shared *[kem.SharedKeySize]byte, seed *[kem.SeedSize]byte, c []byte) {
	wipeWideBand()
	defer wipeWideBand()
	p.decap(shared, seed, c)
}

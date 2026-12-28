//go:build go1.27

// mldsa.go provides MLDSASigner, a post-quantum ML-DSA (FIPS 204) signer
// whose seed and expanded private key both live in SecureBuffers and which
// signs in place.

package secmemcrypto

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"runtime"
	"sync"
	"unsafe"

	"github.com/deadpoets/secmem"

	keygen "github.com/deadpoets/secmem/secmem-crypto/internal/mldsa"
)

// MLDSASigner is a [crypto.Signer] for ML-DSA (FIPS 204, the NIST
// post-quantum signature standard) whose 32-byte seed and whole expanded
// private key are held in [secmem.SecureBuffer]s for the key's lifetime.
// It exists only in builds made with Go 1.27 or later, the first release
// with [crypto/mldsa]; the module's go directive stays at the older
// supported release, so a Go 1.26 build compiles without this type.
//
// All three parameter sets are supported: [mldsa.MLDSA44],
// [mldsa.MLDSA65] and [mldsa.MLDSA87]. NIST approves all three. For CNSA
// 2.0 (US national security systems) use ML-DSA-87, the only set CNSA 2.0
// names; ML-DSA-65 is the usual general-purpose choice.
//
// # Signing in place
//
// crypto/mldsa keeps the expanded key in a [mldsa.PrivateKey]: the seed,
// the secret vectors s1 and s2, t0, the signing seed K, the matrix A and
// the public key, about 88 KiB whatever the parameter set. That struct holds
// no pointers, so it can live in a locked buffer. This type expands the seed
// into one once, at construction, and from then on calls the standard
// library's own Sign on the key where it lies.
//
// [mldsa.NewPrivateKey] cannot be used for the expansion: it builds the key
// in a heap object of its own that nothing outside the standard library can
// wipe. internal/mldsa carries the standard library's key expansion, changed
// only to write into the buffer; see its doc.go. Before the first key is
// built, the process expands a fixed public seed both ways and compares
// every byte, and construction fails if they differ, so a toolchain that
// lays the key out differently is refused rather than signed with. Because
// the expansion runs outside the standard library's FIPS 140-3 module, a key
// built here is, to that module, an imported one, and in FIPS 140-3 mode the
// constructors return [ErrFIPSMode] unless given [AllowOutsideFIPSModule].
// Where a validated module must do the signing, use [crypto/mldsa] itself in a
// program built with GOFIPS140=v1.26.0. With Go 1.27, GOFIPS140=certified selects
// module v1.0.0, which has no ML-DSA.
//
// # What it leaves behind
//
// Nothing that gives the key away is put on the heap, by construction or by
// Sign, so unlike [RSASigner] and [ECDSASigner] this type is
// not refused on a legacy build and [AllowHeapTransients] has no effect on
// it. The per-signature secrets — the masking vector y, from which a single
// signature gives s1 away, c·s1, c·s2, c·t0 and the nonce state — are on the
// stack, up to about 66 KiB of it. That is wider than the 32 KiB band
// [secmem.Scrub] wipes on a build without GOEXPERIMENT=runtimesecret, so a
// wider one is wiped before and after the standard library runs.
//
// A stack wipe is only good for the stack it runs on, and the collector may
// move a goroutine to a smaller stack at almost any call, freeing the old one
// as it is. It does so only while less than a quarter of the stack is in use.
// On a legacy build construction and Sign therefore run on a goroutine of
// their own, whose stack is always more than a quarter full while it holds a
// secret; see runHeld. On a runtimesecret build the runtime erases a stack
// it moves off, and no goroutine is started.
//
// What remains is the platform's: where [secmem.Capabilities] reports
// AsyncPreemptSuppressed false (Windows, for one), an asynchronous preemption
// inside the window can save registers to memory nothing here reaches.
//
// Signing is hedged ([mldsa.PrivateKey.Sign]): the randomness comes from
// the standard library's internal generator, not from the io.Reader
// argument. Deterministic ML-DSA is deliberately not offered — without
// fresh randomness, a fault induced during signing can reveal the key.
//
// # Memory, sealing and concurrency
//
// The expanded key needs about 88 KiB of locked memory per signer in
// addition to the seed's buffer; see [secmem.EnsureMemlockLimit] for a
// process that holds many.
//
// The key is in two buffers, and the expanded one contains the seed, so
// sealing the seed's buffer through a retained reference protects nothing at
// rest: use [MLDSASigner.Seal], which seals both. Sign refuses if either
// buffer is sealed or destroyed, but only [MLDSASigner.Destroy] releases
// the expanded key.
//
// Concurrent Sign calls are safe: the standard library only reads the key,
// and each call borrows the buffer under its read lock. A signer that nothing
// refers to any more is wiped and released by the garbage collector: see
// [Signer], also for its use as a TLS key.
//
// Suite: CNSA 2.0 with ML-DSA-87; not CNSA with ML-DSA-44 or ML-DSA-65. NIST-approved. Quantum-resistant.
type MLDSASigner struct {
	seedBuf *secmem.SecureBuffer
	keyBuf  *secmem.SecureBuffer // holds one mldsa.PrivateKey value
	params  mldsa.Parameters
	pub     *mldsa.PublicKey // public, captured at construction
	buf     bufferOptions    // for the buffers the Marshal methods allocate
	// sealMu makes Seal and Unseal of the two buffers one step. A pointer, so
	// that a copy of the struct, which is the same key, has the same lock.
	sealMu *sync.Mutex
}

var _ Signer = (*MLDSASigner)(nil)

func (*MLDSASigner) isSigner() {}

// mldsaKeySize is the size of the value the key buffer holds.
const mldsaKeySize = int(unsafe.Sizeof(mldsa.PrivateKey{}))

// mldsaLayoutErr reports, once per process, whether the standard library's
// mldsa.PrivateKey is still the value this package builds. First, that it
// may be placed in memory the garbage collector does not scan: no pointer,
// slice, string, map, interface, channel or function anywhere inside it.
// Then, that internal/mldsa's expansion of a fixed, public seed is byte for
// byte the standard library's, for every parameter set: the copy is written
// by one and read by the other, and equal bytes is the whole contract
// between them. A package var so a test can simulate a toolchain where it
// does not hold.
var mldsaLayoutErr = sync.OnceValue(func() error {
	if err := mldsaPointerFree(reflect.TypeFor[mldsa.PrivateKey](), "mldsa.PrivateKey"); err != nil {
		return err
	}
	if got := int(unsafe.Sizeof(keygen.PrivateKey{})); got != mldsaKeySize {
		return fmt.Errorf("secmemcrypto: ML-DSA: the standard library's key is %d bytes and this package's is %d on %s", mldsaKeySize, got, runtime.Version())
	}
	var seed [mldsa.PrivateKeySize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	ours := new(keygen.PrivateKey)
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		theirs, err := mldsa.NewPrivateKey(params, seed[:])
		if err != nil {
			return fmt.Errorf("secmemcrypto: ML-DSA: key expansion self-check: %w", err)
		}
		//nolint:gosec // G103: audited — a pointer-free value's own memory, exactly its size (checked above).
		if b := unsafe.Slice((*byte)(unsafe.Pointer(ours)), mldsaKeySize); !keygen.ExpandInto(ours, &seed, mldsaSet(params)) || !bytes.Equal(b, mldsaKeyBytes(theirs)) {
			return fmt.Errorf("secmemcrypto: ML-DSA: this package expands %s keys differently from %s's standard library; refusing to build one", params, runtime.Version())
		}
	}
	return nil
})

// mldsaSet is internal/mldsa's number for params, 0 if it is not one of the
// three sets.
func mldsaSet(params mldsa.Parameters) int {
	switch params {
	case mldsa.MLDSA44():
		return keygen.MLDSA44
	case mldsa.MLDSA65():
		return keygen.MLDSA65
	case mldsa.MLDSA87():
		return keygen.MLDSA87
	default:
		return 0
	}
}

// mldsaPointerFree returns an error naming the first field of t, at path,
// that is or contains a reference type.
func mldsaPointerFree(t reflect.Type, path string) error {
	switch t.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64,
		reflect.Float32, reflect.Float64, reflect.Complex64, reflect.Complex128:
		return nil
	case reflect.Array:
		return mldsaPointerFree(t.Elem(), path+"[]")
	case reflect.Struct:
		for i := range t.NumField() {
			f := t.Field(i)
			if err := mldsaPointerFree(f.Type, path+"."+f.Name); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("secmemcrypto: ML-DSA: %s is a %s on %s; the expanded key cannot be held in locked memory", path, t.Kind(), runtime.Version())
	}
}

// mldsaRegionKey views a key buffer's bytes as the mldsa.PrivateKey they
// hold. The buffer is page-aligned, which the check confirms rather than
// assumes, since a misaligned view would be undefined behaviour.
func mldsaRegionKey(region []byte) (*mldsa.PrivateKey, error) {
	if err := mldsaLayoutErr(); err != nil {
		return nil, err
	}
	if len(region) != mldsaKeySize {
		return nil, fmt.Errorf("secmemcrypto: ML-DSA: key buffer is %d bytes, want %d", len(region), mldsaKeySize)
	}
	p := unsafe.Pointer(unsafe.SliceData(region)) //nolint:gosec // G103: audited — the buffer's base, checked for alignment below.
	if uintptr(p)%unsafe.Alignof(mldsa.PrivateKey{}) != 0 {
		return nil, errors.New("secmemcrypto: ML-DSA: key buffer is not aligned for the key")
	}
	//nolint:gosec // G103: audited — a pointer-free value (mldsaLayoutErr) at an aligned address of exactly its size.
	return (*mldsa.PrivateKey)(p), nil
}

// mldsaKeyBytes is the memory of a heap mldsa.PrivateKey, for the self-check.
func mldsaKeyBytes(sk *mldsa.PrivateKey) []byte {
	//nolint:gosec // G103: audited — the key's own memory, exactly its size; it holds no pointers (mldsaLayoutErr).
	return unsafe.Slice((*byte)(unsafe.Pointer(sk)), mldsaKeySize)
}

var errMLDSAParams = errors.New("secmemcrypto: ML-DSA: parameters must be mldsa.MLDSA44(), MLDSA65() or MLDSA87()")

// GenerateMLDSASigner generates a fresh 32-byte ML-DSA seed directly into a
// new SecureBuffer using crypto/rand, and expands it for params. With the
// default [crypto/rand.Reader] the seed is never materialized on the Go heap
// at all; see [GenerateEd25519Signer] for the caveat about a replaced Reader.
//
// To persist the generated key, use [MLDSASigner.MarshalPKCS8PrivateKey] or
// [MLDSASigner.WithSeed]; the seed is ML-DSA's standard private key encoding,
// the one [mldsa.NewPrivateKey] takes. opts may carry [BufferOptions] for
// both of the key's buffers.
func GenerateMLDSASigner(params mldsa.Parameters, opts ...Option) (*MLDSASigner, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: generate ML-DSA key"); err != nil {
		return nil, err
	}
	if mldsaSet(params) == 0 {
		return nil, errMLDSAParams
	}
	seedBuf, err := o.buf.newEmptyBuffer(mldsa.PrivateKeySize)
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: allocate seed buffer: %w", err)
	}
	if err := seedBuf.WithBytesErr(func(seed []byte) error {
		_, e := io.ReadFull(rand.Reader, seed)
		return e
	}); err != nil {
		_ = seedBuf.Destroy()
		return nil, fmt.Errorf("secmemcrypto: generate seed: %w", err)
	}
	s, err := newMLDSASigner(params, seedBuf, o.buf)
	if err != nil {
		_ = seedBuf.Destroy()
		return nil, err
	}
	return s, nil
}

// NewMLDSASigner wraps an existing 32-byte ML-DSA seed already held in a
// SecureBuffer, for the parameter set params (the seed does not record
// which one it was generated for; the same seed gives an unrelated key
// under each). The seed is expanded once into a second locked buffer the
// signer allocates (see the type comment). On success, the MLDSASigner owns
// seedBuf — call [MLDSASigner.Destroy] to release it. On failure, ownership
// is not transferred.
func NewMLDSASigner(params mldsa.Parameters, seedBuf *secmem.SecureBuffer, opts ...Option) (*MLDSASigner, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: new ML-DSA key"); err != nil {
		return nil, err
	}
	if mldsaSet(params) == 0 {
		return nil, errMLDSAParams
	}
	return newMLDSASigner(params, seedBuf, o.buf)
}

func newMLDSASigner(params mldsa.Parameters, seedBuf *secmem.SecureBuffer, b bufferOptions) (*MLDSASigner, error) {
	if seedBuf == nil {
		return nil, errors.New("secmemcrypto: nil SecureBuffer")
	}
	if err := bufferGone(seedBuf); err != nil {
		return nil, fmt.Errorf("secmemcrypto: new ML-DSA key: %w", err)
	}
	if n := seedBuf.Len(); n != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrBadSeedLength, n, mldsa.PrivateKeySize)
	}
	if err := mldsaLayoutErr(); err != nil {
		return nil, err
	}
	keyBuf, err := b.newEmptyBuffer(mldsaKeySize)
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: allocate ML-DSA key buffer: %w", err)
	}
	var pubBytes []byte
	err = runHeld(func() error {
		return seedBuf.WithBytesErr(func(seed []byte) error {
			return keyBuf.WithBytesErr(func(region []byte) error {
				var e error
				pubBytes, e = expandMLDSAInto(region, params, seed)
				return e
			})
		})
	})
	if err != nil {
		_ = keyBuf.Destroy()
		return nil, onePrefix("secmemcrypto: new ML-DSA key", err)
	}
	pub, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		_ = keyBuf.Destroy()
		return nil, fmt.Errorf("secmemcrypto: new ML-DSA key: %w", err)
	}
	return &MLDSASigner{seedBuf: seedBuf, keyBuf: keyBuf, params: params, pub: pub, buf: b, sealMu: new(sync.Mutex)}, nil
}

// expandMLDSAInto expands seed into region and returns the public key's
// encoding.
//
//go:noinline
func expandMLDSAInto(region []byte, params mldsa.Parameters, seed []byte) (pub []byte, err error) {
	if _, err := mldsaRegionKey(region); err != nil {
		return nil, err
	}
	//nolint:gosec // G103: audited — the same view mldsaRegionKey just checked, as the type of identical layout this package writes (mldsaLayoutErr).
	dst := (*keygen.PrivateKey)(unsafe.Pointer(unsafe.SliceData(region)))
	wipeWideBand()
	defer wipeWideBand()
	if !keygen.ExpandInto(dst, (*[mldsa.PrivateKeySize]byte)(seed), mldsaSet(params)) {
		return nil, errMLDSAParams
	}
	return dst.PublicBytes(), nil
}

// Public implements crypto.Signer. It returns a fresh *[mldsa.PublicKey] on
// every call, computed at construction: it touches no secret material and
// keeps working after Destroy. Returns nil on a nil receiver.
func (s *MLDSASigner) Public() crypto.PublicKey {
	if s == nil || s.pub == nil {
		return nil
	}
	pub := *s.pub
	return &pub
}

// Parameters reports the signer's parameter set.
func (s *MLDSASigner) Parameters() mldsa.Parameters {
	if s == nil {
		return mldsa.Parameters{}
	}
	return s.params
}

// Sign implements crypto.Signer. It signs message with pure ML-DSA, hedged:
// rand is ignored, as by [mldsa.PrivateKey.Sign], which draws its
// randomness internally.
//
// opts behaves as for [mldsa.PrivateKey.Sign]: nil or a zero hash signs
// with an empty context; an [*mldsa.Options] supplies a context string (at
// most 255 bytes); [crypto.MLDSAMu] signs an externally computed 64-byte
// message representative μ instead of a message. Any other hash is an
// error — HashML-DSA is not implemented by the standard library.
//
// message is the message itself, not a digest: the crypto.Signer parameter
// is named digest by convention only.
func (s *MLDSASigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s == nil || s.keyBuf == nil {
		return nil, fmt.Errorf("secmemcrypto: sign: %w", secmem.ErrDestroyed)
	}
	if err := bufferGone(s.seedBuf); err != nil {
		return nil, fmt.Errorf("secmemcrypto: sign: %w", err)
	}
	if s.seedBuf.IsSealed() {
		return nil, fmt.Errorf("secmemcrypto: sign: %w", secmem.ErrSealed)
	}
	var sig []byte
	err := runHeld(func() error {
		var e error
		sig, e = s.signHere(message, opts)
		return e
	})
	if err != nil {
		return nil, onePrefix("secmemcrypto: sign", err)
	}
	return sig, nil
}

// signHere signs on the current goroutine's stack; runHeld supplies one it
// is safe on.
func (s *MLDSASigner) signHere(message []byte, opts crypto.SignerOpts) (sig []byte, err error) {
	err = s.keyBuf.WithBytesErr(func(region []byte) error {
		var e error
		sig, e = signMLDSAInPlace(region, message, opts)
		return e
	})
	return sig, err
}

// signMLDSAInPlace runs the standard library's hedged Sign on the key in
// region, between two wipes of the stack band it uses.
//
//go:noinline
func signMLDSAInPlace(region, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	sk, err := mldsaRegionKey(region)
	if err != nil {
		return nil, err
	}
	wipeWideBand()
	defer wipeWideBand()
	return sk.Sign(nil, message, opts)
}

// SignMessage implements [crypto.MessageSigner]. ML-DSA signs the message
// itself, so this is [MLDSASigner.Sign].
func (s *MLDSASigner) SignMessage(rand io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.Sign(rand, msg, opts)
}

// WithSeed borrows the 32-byte seed for the duration of fn — the deliberate
// egress point for persisting a generated key. The slice is valid ONLY
// inside fn and must not be retained. Returns an error wrapping
// [secmem.ErrDestroyed] or [secmem.ErrSealed] when the seed is no longer
// accessible.
func (s *MLDSASigner) WithSeed(fn func(seed []byte) error) error {
	if s == nil || s.seedBuf == nil {
		return fmt.Errorf("secmemcrypto: with seed: %w", secmem.ErrDestroyed)
	}
	return s.seedBuf.WithBytesErr(fn)
}

// Equal reports whether s's public key equals x, which must be an
// *[mldsa.PublicKey] (typically other.Public()); any other type compares
// false. Returns false on a nil receiver.
func (s *MLDSASigner) Equal(x crypto.PublicKey) bool {
	if s == nil || s.pub == nil {
		return false
	}
	return s.pub.Equal(x)
}

// Seal seals both of the key's buffers, as [secmem.SecureBuffer.Seal] does
// one: until [MLDSASigner.Unseal], Sign and WithSeed return an error wrapping
// [secmem.ErrSealed]; Public, Equal and Parameters keep working. It waits for
// a Sign in progress. If either buffer cannot be sealed Seal returns an error
// and unseals the other, so the signer is left usable rather than half
// sealed; if that fails too the error says so and Sign refuses. Idempotent.
func (s *MLDSASigner) Seal() error {
	if s == nil || s.keyBuf == nil {
		return fmt.Errorf("secmemcrypto: seal: %w", secmem.ErrDestroyed)
	}
	s.sealMu.Lock()
	defer s.sealMu.Unlock()
	if err := s.keyBuf.Seal(); err != nil {
		return fmt.Errorf("secmemcrypto: seal: %w", err)
	}
	if err := s.seedBuf.Seal(); err != nil {
		return fmt.Errorf("secmemcrypto: seal: %w", errors.Join(err, s.keyBuf.Unseal()))
	}
	return nil
}

// Unseal reverses [MLDSASigner.Seal]. If either buffer cannot be unsealed —
// one whose contents changed while sealed fails with [secmem.ErrIntegrity] —
// it returns an error and leaves the signer sealed. Idempotent.
func (s *MLDSASigner) Unseal() error {
	if s == nil || s.keyBuf == nil {
		return fmt.Errorf("secmemcrypto: unseal: %w", secmem.ErrDestroyed)
	}
	s.sealMu.Lock()
	defer s.sealMu.Unlock()
	if err := s.seedBuf.Unseal(); err != nil {
		return fmt.Errorf("secmemcrypto: unseal: %w", err)
	}
	if err := s.keyBuf.Unseal(); err != nil {
		return fmt.Errorf("secmemcrypto: unseal: %w", errors.Join(err, s.seedBuf.Seal()))
	}
	return nil
}

// Capabilities reports which protections the memory that holds the key got; see
// [Ed25519Signer.Capabilities]. The key is in two buffers, and each field has the
// weaker of their values: a protection is reported if both have it, and Insecure
// or UnauthenticatedSeal if either does.
func (s *MLDSASigner) Capabilities() secmem.Capabilities {
	if s == nil {
		return noKeyCapabilities()
	}
	return weakerCapabilities(s.seedBuf.Capabilities(), s.keyBuf.Capabilities())
}

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (s MLDSASigner) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (s MLDSASigner) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb (%v, %s, %x, %+v, %#v, ...)
// prints "[REDACTED]".
func (s MLDSASigner) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", signer) redacts.
func (s MLDSASigner) LogValue() slog.Value { return slog.StringValue(redacted) }

// Destroy wipes and releases the expanded key's buffer and the seed's.
// Destroy is idempotent and nil-receiver safe. Further calls to Sign or
// WithSeed return an error wrapping [secmem.ErrDestroyed]; Public, Equal
// and Parameters keep working, since the public key is not secret.
func (s *MLDSASigner) Destroy() error {
	if s == nil {
		return nil
	}
	return errors.Join(s.keyBuf.Destroy(), s.seedBuf.Destroy())
}

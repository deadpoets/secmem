//go:build go1.27

// mldsa.go provides MLDSASigner, a post-quantum ML-DSA (FIPS 204) signer
// whose seed and expanded private key both live in SecureBuffers and which
// signs in place.

package secmemcrypto

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"reflect"
	"runtime"
	"sync"
	"unsafe"

	"github.com/deadpoets/secmem"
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
// allows; ML-DSA-65 is the usual general-purpose choice.
//
// # Signing in place
//
// crypto/mldsa keeps the expanded key in a [mldsa.PrivateKey]: the seed,
// the secret vectors s1 and s2, t0, the signing seed K, the matrix A and
// the public key, about 88 KiB whatever the parameter set. Unlike every
// other key type crypto/ wraps, that struct holds no pointers — it is flat
// arrays of integers. So this type expands the seed once, at construction,
// copies the value into a locked buffer, wipes the heap original, and from
// then on calls the standard library's own Sign on the copy in the buffer.
// No per-signature expansion happens and Sign reads the key where it lies.
// The "no pointers" property is checked by reflection before any key is
// built (construction fails closed otherwise) and pinned by a test, so a
// toolchain that gives the struct a pointer field fails construction rather
// than placing a Go pointer in memory the collector does not scan.
//
// What Sign leaves behind, measured on go1.27.5: the signature (public) and
// a 16-byte empty options value are its only heap allocations; the
// per-signature secrets — the nonce derivation's SHAKE state, y, c·s1,
// c·s2, c·t0, and the copies of s1, s2 and t0 its arithmetic passes by
// value — stay on the goroutine stack, up to about 66 KiB of it. That is
// wider than the 32 KiB band [secmem.Scrub] wipes on a build without
// GOEXPERIMENT=runtimesecret, so Sign wipes a wider band of its own (see
// mldsaStackBand) before and after the standard library runs. Measured:
// after Sign the dead stack it used reads back as zero, and the residue
// scan finds that signatures add no encoding of the key outside locked
// memory, on either kind of build.
//
// Signing is hedged ([mldsa.PrivateKey.Sign]): the randomness comes from
// the standard library's internal generator, not from the io.Reader
// argument. Deterministic ML-DSA is deliberately not offered — without
// fresh randomness, a fault induced during signing can reveal the key.
//
// # Refused on a legacy build — construction only
//
// Construction is the one moment the key transits the unprotected heap.
// crypto/mldsa has no in-place constructor: [mldsa.NewPrivateKey] expands
// the seed into a heap object inside crypto/internal/fips140/mldsa and then
// copies it into the heap object it returns. The second copy is this
// type's to wipe and is wiped. The first is unreachable from any package
// but the standard library's, and on a build without GOEXPERIMENT=runtimesecret
// it stays in freed heap memory, seed and secrets included, until the
// allocator reuses those pages. On a runtimesecret build the runtime erases
// it at the next garbage collection.
//
// Because of that copy, [GenerateMLDSASigner] and [NewMLDSASigner] refuse
// with [ErrHeapTransients] on every build without GOEXPERIMENT=runtimesecret
// on linux/amd64 or linux/arm64, like [RSASigner], [ECDSASigner] and
// [MLKEM768Key], unless the caller passes [AllowHeapTransients]. The
// refusal comes before the seed is read. Unlike those types, the residual
// is one copy per key, made when the key is built, not one per operation:
// signing adds nothing to it.
//
// # Memory
//
// The expanded key needs about 88 KiB of locked memory per signer in
// addition to the seed's buffer; see [secmem.EnsureMemlockLimit] for a
// process that holds many.
//
// Concurrent Sign calls are safe: the standard library only reads the key,
// and each call borrows the buffer under its read lock. Sealing the seed
// buffer (through a retained reference) makes Sign return an error wrapping
// [secmem.ErrSealed] until Unseal, as for [Ed25519Signer]; the expanded
// key's buffer is the signer's own and is released by
// [MLDSASigner.Destroy].
type MLDSASigner struct {
	seedBuf *secmem.SecureBuffer
	keyBuf  *secmem.SecureBuffer // holds one mldsa.PrivateKey value
	params  mldsa.Parameters
	pub     *mldsa.PublicKey // public, captured at construction
}

var _ Signer = (*MLDSASigner)(nil)

// mldsaKeySize is the size of the value the key buffer holds.
const mldsaKeySize = int(unsafe.Sizeof(mldsa.PrivateKey{}))

// mldsaStackBand is how much stack below the signing call Sign zeroes,
// before and after the standard library runs. go1.27.5's ML-DSA sign
// reaches about 66 KiB below its caller (signInternal's own frame is 62.6
// KiB: every polynomial vector it works on is a stack array) and key
// expansion about 30 KiB; TestMLDSASign_StackDepthWithinBand measures the
// depth on every run and fails when it no longer fits. The band is a
// single local array, so it must stay within the compiler's 128 KiB limit
// for stack-allocated variables; above that it would move to the heap and
// wipe nothing.
//
// The entry wipe also grows the goroutine's stack to the band's depth
// before any secret is on it, so that the standard library's deep frames
// do not trigger a stack copy mid-signature, which would leave a copy of
// the live frames on the abandoned segment.
const mldsaStackBand = 96 << 10

// wipeMLDSAStackBand zeroes mldsaStackBand bytes of stack directly below
// its caller's frame: declaring the array zeroes it, and passing it to a
// function the compiler cannot see into keeps that zeroing from being
// eliminated as a dead store. Plain stores, not the cache-flushing wipe
// SecureWipe performs, because this is stack the goroutine is about to use
// again. Must not be inlined: the band must be a frame of its own, at the
// depth of the call it cleans.
//
//go:noinline
func wipeMLDSAStackBand() {
	var band [mldsaStackBand]byte
	mldsaBandKeep(&band)
}

// mldsaBandKeep does nothing, out of the compiler's sight: a call it cannot
// inline might read the array, so the zeroing before it must happen.
// TestMLDSASign_LeavesNoStackResidue fails if it ever stops happening.
//
//go:noinline
func mldsaBandKeep(*[mldsaStackBand]byte) {}

// mldsaLayoutErr reports, once per process, whether mldsa.PrivateKey is
// still a value that may be placed in memory the garbage collector does not
// scan and wiped with plain stores: no pointer, slice, string, map,
// interface, channel or function anywhere inside it. A package var so a
// test can simulate a toolchain where it is not.
var mldsaLayoutErr = sync.OnceValue(func() error {
	return mldsaPointerFree(reflect.TypeFor[mldsa.PrivateKey](), "mldsa.PrivateKey")
})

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

// mldsaKeyBytes is the memory of a heap mldsa.PrivateKey, for the copy into
// the buffer and the wipe that follows it.
func mldsaKeyBytes(sk *mldsa.PrivateKey) []byte {
	//nolint:gosec // G103: audited — the key's own memory, exactly its size; it holds no pointers (mldsaLayoutErr).
	return unsafe.Slice((*byte)(unsafe.Pointer(sk)), mldsaKeySize)
}

func mldsaParamsValid(params mldsa.Parameters) bool {
	return params == mldsa.MLDSA44() || params == mldsa.MLDSA65() || params == mldsa.MLDSA87()
}

var errMLDSAParams = errors.New("secmemcrypto: ML-DSA: parameters must be mldsa.MLDSA44(), MLDSA65() or MLDSA87()")

// GenerateMLDSASigner generates a fresh 32-byte ML-DSA seed directly into a
// new SecureBuffer using crypto/rand, and expands it for params. With the
// default [crypto/rand.Reader] the seed is never materialized on the Go heap
// by the generation itself; see [GenerateEd25519Signer] for the caveat
// about a replaced Reader, and the type comment for the expansion that
// follows.
//
// To persist the generated key, use [MLDSASigner.WithSeed]; the seed is
// ML-DSA's standard private key encoding, the one [mldsa.NewPrivateKey]
// takes. opts may carry [BufferOptions] for both of the key's buffers.
//
// On a build without GOEXPERIMENT=runtimesecret it returns an error wrapping
// [ErrHeapTransients] unless opts include [AllowHeapTransients]; see the
// type comment.
func GenerateMLDSASigner(params mldsa.Parameters, opts ...Option) (*MLDSASigner, error) {
	o := resolveOptions(opts)
	if err := o.checkHeapTransients("secmemcrypto: generate ML-DSA key"); err != nil {
		return nil, err
	}
	if !mldsaParamsValid(params) {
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
//
// On a build without GOEXPERIMENT=runtimesecret it returns an error wrapping
// [ErrHeapTransients] unless opts include [AllowHeapTransients]; see the
// type comment.
func NewMLDSASigner(params mldsa.Parameters, seedBuf *secmem.SecureBuffer, opts ...Option) (*MLDSASigner, error) {
	o := resolveOptions(opts)
	if err := o.checkHeapTransients("secmemcrypto: new ML-DSA key"); err != nil {
		return nil, err
	}
	if !mldsaParamsValid(params) {
		return nil, errMLDSAParams
	}
	return newMLDSASigner(params, seedBuf, o.buf)
}

func newMLDSASigner(params mldsa.Parameters, seedBuf *secmem.SecureBuffer, b bufferOptions) (*MLDSASigner, error) {
	if seedBuf == nil {
		return nil, errors.New("secmemcrypto: nil SecureBuffer")
	}
	if seedBuf.IsDestroyed() {
		return nil, fmt.Errorf("secmemcrypto: new ML-DSA key: %w", secmem.ErrDestroyed)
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
	err = secmem.ScrubErr(func() error {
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
		return nil, fmt.Errorf("secmemcrypto: new ML-DSA key: %w", err)
	}
	pub, err := mldsa.NewPublicKey(params, pubBytes)
	if err != nil {
		_ = keyBuf.Destroy()
		return nil, fmt.Errorf("secmemcrypto: new ML-DSA key: %w", err)
	}
	return &MLDSASigner{seedBuf: seedBuf, keyBuf: keyBuf, params: params, pub: pub}, nil
}

// expandMLDSAInto expands seed into region and returns the public key's
// encoding. The heap key crypto/mldsa returns is wiped before return; the
// one it copied that from is out of reach (see the type comment).
//
//go:noinline
func expandMLDSAInto(region []byte, params mldsa.Parameters, seed []byte) (pub []byte, err error) {
	dst, err := mldsaRegionKey(region)
	if err != nil {
		return nil, err
	}
	wipeMLDSAStackBand()
	defer wipeMLDSAStackBand()
	sk, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, err
	}
	copy(region, mldsaKeyBytes(sk))
	wipeMLDSAHeapKey(sk)
	return dst.PublicKey().Bytes(), nil
}

// wipeMLDSAHeapKey zeroes a heap mldsa.PrivateKey, all of it: the value
// holds no pointers (mldsaLayoutErr), so a plain wipe of its memory is
// sound. A package var so a test can wrap it to prove construction wipes
// the live heap copy; production always runs the value defined here.
var wipeMLDSAHeapKey = func(sk *mldsa.PrivateKey) {
	secmem.SecureWipe(mldsaKeyBytes(sk))
	runtime.KeepAlive(sk)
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
	if s.seedBuf.IsSealed() {
		return nil, fmt.Errorf("secmemcrypto: sign: %w", secmem.ErrSealed)
	}
	var sig []byte
	err := secmem.ScrubErr(func() error {
		return s.keyBuf.WithBytesErr(func(region []byte) error {
			var e error
			sig, e = signMLDSAInPlace(region, message, opts)
			return e
		})
	})
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: sign: %w", err)
	}
	return sig, nil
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
	wipeMLDSAStackBand()
	defer wipeMLDSAStackBand()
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

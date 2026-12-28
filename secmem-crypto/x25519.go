// x25519.go provides X25519Key, an X25519 Diffie-Hellman key whose private
// scalar lives in a SecureBuffer.

package secmemcrypto

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"

	"github.com/deadpoets/secmem"
	"github.com/deadpoets/secmem/secmem-crypto/internal/x25519"
)

// ErrBadScalarLength is returned when a raw private scalar does not have
// the exact length its algorithm requires: 32 bytes for X25519 ([X25519Key]),
// or the curve's fixed encoding size for ECDSA ([ECDSASigner] — 32/48/66
// bytes for P-256/P-384/P-521).
var ErrBadScalarLength = errors.New("secmemcrypto: bad scalar length")

// ErrLowOrderPoint is returned, wrapped, by [X25519Key.SharedSecret] for a
// peer public key whose shared secret would be all zero: one of the
// low-order points, which a peer sends by mistake or to force a known key.
var ErrLowOrderPoint = errors.New("bad input point: low order point")

// x25519Basepoint is the canonical base point, u = 9.
var x25519Basepoint = [x25519.PointSize]byte{9}

// X25519Key is an X25519 (Curve25519) Diffie-Hellman private key whose
// 32-byte scalar lives in a [secmem.SecureBuffer] for its entire lifetime
// and is used where it lies: the constructors, for the public key, and
// SharedSecret run the RFC 7748 ladder directly over the borrowed scalar,
// inside [secmem.ScrubErr], and SharedSecret writes the result straight into
// the SecureBuffer it returns.
//
// The ladder is the standard library's own (crypto/ecdh's x25519ScalarMult,
// copied verbatim into internal/x25519 and pinned to the toolchain's source
// by a test). It is called directly because everything around it in the
// standard library puts the key on the heap: crypto/ecdh copies the scalar
// into a heap PrivateKey, and golang.org/x/crypto/curve25519 builds one per
// call and returns the shared secret as a fresh heap slice. With the ladder
// called in place, the clamped scalar and the field elements are locals of a
// function that allocates nothing, so they live only on the stack the
// Scrub window wipes. The out-of-process residue test finds neither the
// scalar nor the shared secret outside locked memory, on either build mode.
//
// What is left is the operation itself: while a constructor or SharedSecret is
// running, its stack holds key-dependent state, as any implementation's does.
//
// A key that nothing refers to any more is wiped and released by the garbage
// collector: see [Signer].
//
// Suite: not CNSA. Not NIST-approved. Not quantum-resistant. For CNSA 2.0 use [MLKEM1024Key].
type X25519Key struct {
	scalarBuf *secmem.SecureBuffer
	pub       [x25519.PointSize]byte // public, computed at construction
	buf       bufferOptions          // for the buffers SharedSecret and the Marshal methods allocate
}

// GenerateX25519Key generates a fresh X25519 scalar directly into a new
// SecureBuffer using crypto/rand. With the default [crypto/rand.Reader]
// the scalar is never materialized on the Go heap; see
// [GenerateEd25519Signer] for the caveat about a replaced Reader.
//
// To persist the generated key, use [X25519Key.MarshalPKCS8PrivateKey] or
// [X25519Key.WithScalar]. opts may carry
// [BufferOptions] for the scalar's buffer and, later, those its methods return.
func GenerateX25519Key(opts ...Option) (*X25519Key, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: generate x25519 key"); err != nil {
		return nil, err
	}
	buf, err := o.buf.newEmptyBuffer(x25519.ScalarSize)
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: allocate scalar buffer: %w", err)
	}
	if err := buf.WithBytesErr(func(scalar []byte) error {
		_, e := io.ReadFull(rand.Reader, scalar)
		return e
	}); err != nil {
		_ = buf.Destroy()
		return nil, fmt.Errorf("secmemcrypto: generate scalar: %w", err)
	}
	k, err := newX25519Key(buf, o)
	if err != nil {
		_ = buf.Destroy()
		return nil, err
	}
	return k, nil
}

// NewX25519Key wraps an existing 32-byte X25519 scalar already held in a
// SecureBuffer. On success, the X25519Key owns scalarBuf — call [X25519Key.Destroy]
// to release it. On failure, ownership is not transferred.
//
// The scalar is stored as given; X25519 clamps it per RFC 7748 at each use,
// so an unclamped scalar is accepted and behaves identically to its clamped
// form for PublicKey/SharedSecret.
//
// The constructor allocates no SecureBuffer, but the key keeps opts'
// [BufferOptions] for the buffers its methods return.
func NewX25519Key(scalarBuf *secmem.SecureBuffer, opts ...Option) (*X25519Key, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: new x25519 key"); err != nil {
		return nil, err
	}
	if scalarBuf == nil {
		return nil, errors.New("secmemcrypto: nil SecureBuffer")
	}
	if err := bufferGone(scalarBuf); err != nil {
		return nil, fmt.Errorf("secmemcrypto: new x25519 key: %w", err)
	}
	if n := scalarBuf.Len(); n != x25519.ScalarSize {
		return nil, fmt.Errorf("%w: got %d, want %d", ErrBadScalarLength, n, x25519.ScalarSize)
	}
	return newX25519Key(scalarBuf, o)
}

// newX25519Key computes the public key (scalar × basepoint) and returns the
// key. The caller has checked the options.
func newX25519Key(scalarBuf *secmem.SecureBuffer, o options) (*X25519Key, error) {
	var pub [x25519.PointSize]byte
	err := secmem.ScrubErr(func() error {
		return scalarBuf.WithBytesErr(func(scalar []byte) error {
			if err := checkX25519Scalar(scalar); err != nil {
				return err
			}
			x25519.ScalarMult(&pub, (*[x25519.ScalarSize]byte)(scalar), &x25519Basepoint)
			return nil
		})
	})
	if err != nil {
		return nil, onePrefix("secmemcrypto: new x25519 key", err)
	}
	return &X25519Key{scalarBuf: scalarBuf, pub: pub, buf: o.buf}, nil
}

// PublicKey returns the X25519 public key. It is not secret. It was computed
// once at construction, so, like [Ed25519Signer.Public], it keeps working after
// Destroy and while the key is sealed. It returns an error only on a nil or
// zero-value receiver.
func (k *X25519Key) PublicKey() ([32]byte, error) {
	if k == nil || k.scalarBuf == nil {
		return [32]byte{}, fmt.Errorf("secmemcrypto: public key: %w", secmem.ErrDestroyed)
	}
	return k.pub, nil
}

// checkX25519Scalar re-checks, inside a borrow, the length the constructor
// checked: the buffer can have been truncated since through a reference the
// caller kept, and the conversion to the ladder's array type panics on a
// short slice.
func checkX25519Scalar(scalar []byte) error {
	if len(scalar) != x25519.ScalarSize {
		return fmt.Errorf("%w: got %d, want %d", ErrBadScalarLength, len(scalar), x25519.ScalarSize)
	}
	return nil
}

// SharedSecret computes the X25519 shared secret with peerPub and returns it
// in a new SecureBuffer (the caller owns and must Destroy it). The secret is
// computed directly into that buffer. It errors if peerPub is a low-order
// point — X25519 would yield an all-zero shared secret, which must never be
// used as key material; that error wraps [ErrLowOrderPoint] — or if this key
// is destroyed or sealed.
func (k *X25519Key) SharedSecret(peerPub [32]byte) (*secmem.SecureBuffer, error) {
	if k == nil {
		return nil, fmt.Errorf("secmemcrypto: shared secret: %w", secmem.ErrDestroyed)
	}
	if err := bufferGone(k.scalarBuf); err != nil {
		return nil, fmt.Errorf("secmemcrypto: shared secret: %w", err)
	}
	if k.scalarBuf.IsSealed() {
		return nil, fmt.Errorf("secmemcrypto: shared secret: %w", secmem.ErrSealed)
	}
	out, err := k.buf.newEmptyBuffer(x25519.PointSize)
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: allocate shared secret buffer: %w", err)
	}
	err = secmem.ScrubErr(func() error {
		return k.scalarBuf.WithBytesErr(func(scalar []byte) error {
			if err := checkX25519Scalar(scalar); err != nil {
				return err
			}
			return out.WithBytesErr(func(dst []byte) error {
				x25519.ScalarMult((*[x25519.PointSize]byte)(dst), (*[x25519.ScalarSize]byte)(scalar), &peerPub)
				var zero [x25519.PointSize]byte
				if subtle.ConstantTimeCompare(dst, zero[:]) == 1 {
					return ErrLowOrderPoint
				}
				return nil
			})
		})
	})
	if err != nil {
		_ = out.Destroy()
		return nil, onePrefix("secmemcrypto: shared secret", err)
	}
	return out, nil
}

// WithScalar borrows the 32-byte scalar for the duration of fn — the
// deliberate egress point for persisting a generated key. The slice is
// valid ONLY inside fn and must not be retained; any copy fn makes leaves
// secmem's protection and becomes the caller's responsibility. Returns an
// error wrapping [secmem.ErrDestroyed] or [secmem.ErrSealed] when the
// scalar is no longer accessible.
func (k *X25519Key) WithScalar(fn func(scalar []byte) error) error {
	if k == nil || k.scalarBuf == nil {
		return fmt.Errorf("secmemcrypto: with scalar: %w", secmem.ErrDestroyed)
	}
	return k.scalarBuf.WithBytesErr(fn)
}

// ConstantTimeEqual reports, in constant time, whether k and other hold the same
// scalar bytes. Two scalars that differ only in the bits X25519 clamps away make
// the same public key but compare unequal.
//
// If either key cannot be read it returns false and an error: one wrapping
// [secmem.ErrDestroyed] for a nil or destroyed key, or [secmem.ErrSealed] for
// a sealed one. Check the error first; without it, two
// copies of one key would look like different keys whenever one is sealed.
func (k *X25519Key) ConstantTimeEqual(other *X25519Key) (bool, error) {
	if k == nil || other == nil || k.scalarBuf == nil || other.scalarBuf == nil {
		return false, fmt.Errorf("secmemcrypto: compare x25519 keys: %w", secmem.ErrDestroyed)
	}
	if k.scalarBuf == other.scalarBuf {
		// Same backing buffer: equal by identity, if it can be read. One
		// borrow finds out; a second would be a re-entrant read lock.
		if err := k.scalarBuf.WithBytesErr(checkX25519Scalar); err != nil {
			return false, onePrefix("secmemcrypto: compare x25519 keys", err)
		}
		return true, nil
	}
	// Acquire the two read locks in a FIXED GLOBAL ORDER. Taking them in
	// argument order is an ABBA deadlock: k.ConstantTimeEqual(other) and
	// other.ConstantTimeEqual(k) running concurrently grab them in opposite
	// directions, and secmem's lock is writer-preferring, so a read acquire
	// blocks behind any queued writer — each goroutine then holds one and waits
	// forever for the other, wedging Destroy and WipeAllSecrets with them.
	//
	// Ordered by LockOrder, the buffer's process-unique registration ordinal:
	// stable for the buffer's lifetime and independent of object placement, so
	// unlike an address it needs no assumption about GC behaviour. The core
	// orders Secret.ConstantTimeEqual by the same ordinal.
	//
	// Swapping the operands is safe because equality is symmetric.
	first, second := k.scalarBuf, other.scalarBuf
	if first.LockOrder() > second.LockOrder() {
		first, second = second, first
	}
	var equal bool
	err := first.WithBytesErr(func(a []byte) error {
		return second.WithBytesErr(func(b []byte) error {
			if err := errors.Join(checkX25519Scalar(a), checkX25519Scalar(b)); err != nil {
				return err
			}
			equal = subtle.ConstantTimeCompare(a, b) == 1
			return nil
		})
	})
	if err != nil {
		return false, onePrefix("secmemcrypto: compare x25519 keys", err)
	}
	return equal, nil
}

// Seal closes the key while it is idle, as [secmem.SecureBuffer.Seal] does a
// buffer: until [X25519Key.Unseal], SharedSecret, WithScalar,
// ConstantTimeEqual and the Marshal methods return an error wrapping
// [secmem.ErrSealed]. PublicKey keeps working. It waits for an operation in
// progress. Idempotent. See [Signer], "Sealing an idle key".
func (k *X25519Key) Seal() error {
	if k == nil {
		return sealKey(nil)
	}
	return sealKey(k.scalarBuf)
}

// Unseal reverses [X25519Key.Seal]. On an error the key stays sealed; a key
// whose contents changed while it was sealed fails with [secmem.ErrIntegrity].
// Idempotent.
func (k *X25519Key) Unseal() error {
	if k == nil {
		return unsealKey(nil)
	}
	return unsealKey(k.scalarBuf)
}

// Destroy wipes and releases the underlying scalar buffer. Destroy is
// idempotent and nil-receiver safe.
func (k *X25519Key) Destroy() error {
	if k == nil {
		return nil
	}
	return k.scalarBuf.Destroy()
}

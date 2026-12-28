// aead.go decrypts into and encrypts from a [secmem.SecureBuffer], so the
// plaintext of an AEAD operation never lands on the ordinary Go heap as an
// intermediate the caller has to remember to wipe.

package secmemcrypto

import (
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/deadpoets/secmem"
)

// OpenInto authenticates and decrypts ciphertext with aead, writing the
// plaintext DIRECTLY into out. The common `aead.Open(nil, ...)` idiom returns
// plaintext on the heap first and only then copies it into protected memory,
// leaving a plaintext copy that the garbage collector reclaims at some later
// point and does not zero; OpenInto avoids it by decrypting in place inside
// the locked buffer.
//
// out must be sized to exactly the plaintext length — len(ciphertext) -
// aead.Overhead(). A different size is an error, never a silent heap
// allocation: an undersized buffer would otherwise force the AEAD to allocate
// the plaintext on the heap (the very thing this avoids), and an oversized
// one would leave stale bytes past the plaintext. For an empty plaintext that
// means a buffer cut to nothing with [secmem.SecureBuffer.Truncate]: the core
// does not allocate an empty one.
//
// On any decryption failure OpenInto zeroes the output buffer before
// returning: the stdlib GCM and x/crypto ChaCha20Poly1305 AEADs already
// clear dst on authentication failure, but the cipher.AEAD contract does
// not require it, so OpenInto also does it itself — a tampered or corrupt
// ciphertext never leaves plaintext, or partial plaintext, in out for any
// AEAD. The in-place, no-heap-allocation decrypt holds for any AEAD that
// writes its output into the provided dst[:0] (true of the stdlib and
// x/crypto AEADs). That precondition is checked, not assumed: if Open
// returns a slice that is not exactly the buffer's own backing array —
// an AEAD that allocated its output instead of appending into dst —
// OpenInto wipes that stray heap copy, zeroes out, and returns an error
// naming the AEAD, rather than reporting success for plaintext that never
// entered protected memory. The decryption runs inside [secmem.ScrubErr],
// which wipes what the cipher leaves on the stack and in registers.
//
// OpenInto does nothing about the AEAD's own key, which stays wherever the
// caller's cipher.AEAD keeps it; see [WithAESGCM].
//
// out is borrowed for the call; if you nest the call inside another
// buffer's borrow — inside [WithAESGCM], or with the ciphertext or
// additional data read from a SecureBuffer — acquire in ascending
// [secmem.SecureBuffer.LockOrder].
//
// Suite: set by the aead you pass. For CNSA 2.0 use [WithAESGCM] with a 32-byte key.
func OpenInto(out *secmem.SecureBuffer, aead cipher.AEAD, nonce, ciphertext, additionalData []byte) error {
	if aead == nil {
		return errors.New("secmemcrypto: open: nil aead")
	}
	if out == nil {
		return errors.New("secmemcrypto: open: nil output buffer")
	}
	if err := bufferGone(out); err != nil {
		return fmt.Errorf("secmemcrypto: open: %w", err)
	}
	if len(nonce) != aead.NonceSize() {
		return fmt.Errorf("secmemcrypto: open: nonce length %d, want %d", len(nonce), aead.NonceSize())
	}
	if len(ciphertext) < aead.Overhead() {
		return fmt.Errorf("secmemcrypto: open: ciphertext (%d bytes) shorter than the AEAD overhead (%d bytes)", len(ciphertext), aead.Overhead())
	}
	ptLen := len(ciphertext) - aead.Overhead()
	if n := out.Len(); n != ptLen {
		return fmt.Errorf("secmemcrypto: open: output buffer is %d bytes, want exactly %d (the plaintext length) — a mismatched size would force plaintext onto the heap", n, ptLen)
	}

	err := secmem.ScrubErr(func() error {
		return out.WithBytesErr(func(dst []byte) error {
			// dst has len == cap == ptLen, so dst[:0] gives the AEAD a
			// zero-length slice with exactly ptLen capacity: it writes the
			// plaintext in place with no heap allocation (verified against
			// the stdlib gcm sliceForAppend fast path).
			pt, oerr := aead.Open(dst[:0], nonce, ciphertext, additionalData)
			if oerr != nil {
				// Guarantee no unauthenticated plaintext survives, even for
				// an AEAD that overwrites-but-does-not-zero dst on failure.
				secmem.SecureWipe(dst)
				return oerr
			}
			// The returned slice is the only evidence of where the plaintext
			// went. Nothing enforces cipher.AEAD's append contract, and an
			// implementation that returns a fresh allocation leaves dst
			// unwritten and the real plaintext on the GC heap. Fail closed:
			// copying it in would make the buffer correct while hiding the
			// heap exposure the caller chose OpenInto to avoid.
			if len(pt) != ptLen || (ptLen > 0 && &pt[0] != &dst[0]) {
				secmem.SecureWipe(pt) // best-effort: the stray copy is the AEAD's, on the heap
				secmem.SecureWipe(dst)
				return fmt.Errorf("%T did not decrypt in place (returned a %d-byte slice that is not the output buffer, want %d bytes written into it): the plaintext reached the heap; it and the buffer have been wiped", aead, len(pt), ptLen)
			}
			return nil
		})
	})
	if err != nil {
		return fmt.Errorf("secmemcrypto: open: %w", err)
	}
	return nil
}

// SealFrom encrypts and authenticates the plaintext held in the SecureBuffer
// with aead, appending the sealed ciphertext to dst and returning the
// extended slice — the mirror of [OpenInto] for a secret that lives in
// protected memory and must be encrypted without first being copied out to
// a plain []byte. The returned ciphertext is not secret and lives on the
// ordinary heap.
//
// The plaintext is read inside [secmem.ScrubErr]; pass dst as nil (or a
// slice with spare capacity) exactly as you would to cipher.AEAD.Seal.
// Like cipher.AEAD.Seal, it allocates the ciphertext unless dst has the
// capacity for it.
//
// plaintext is borrowed for the call; if you nest the call inside another
// buffer's borrow — inside [WithAESGCM], for instance — acquire in
// ascending [secmem.SecureBuffer.LockOrder].
//
// Suite: set by the aead you pass. For CNSA 2.0 use [WithAESGCM] with a 32-byte key.
func SealFrom(dst []byte, aead cipher.AEAD, nonce []byte, plaintext *secmem.SecureBuffer, additionalData []byte) ([]byte, error) {
	if aead == nil {
		return nil, errors.New("secmemcrypto: seal: nil aead")
	}
	if plaintext == nil {
		return nil, errors.New("secmemcrypto: seal: nil plaintext buffer")
	}
	if err := bufferGone(plaintext); err != nil {
		return nil, fmt.Errorf("secmemcrypto: seal: %w", err)
	}
	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("secmemcrypto: seal: nonce length %d, want %d", len(nonce), aead.NonceSize())
	}

	var out []byte
	err := secmem.ScrubErr(func() error {
		return plaintext.WithBytesErr(func(pt []byte) error {
			out = aead.Seal(dst, nonce, pt, additionalData)
			return nil
		})
	})
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: seal: %w", err)
	}
	return out, nil
}

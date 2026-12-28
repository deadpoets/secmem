// secret.go implements Secret, the leak-safe value type for raw tokens,
// passwords, and API keys.
//
// The redaction methods are IMPLEMENTED, not omitted, so that a formatted or
// marshalled Secret reads "[REDACTED]" rather than as an empty object or a
// pointer value. The contents are never at stake: the struct holds only a
// pointer, and nothing fmt or encoding/json reflects into reaches the region.

package secmem

import (
	"crypto/subtle"
	"fmt"
	"io"
	"log/slog"
)

// redacted is the fixed sentinel every leak-safe method returns. It is
// deliberately constant: it never varies with the secret's length, content,
// or lifecycle state, so nothing can be inferred from it.
const redacted = "[REDACTED]"

// Secret wraps a [SecureBuffer] as a value that is safe to embed in structs
// that get logged, formatted, or marshalled: fmt, log/slog, encoding/json and
// users of [encoding.TextMarshaler] print "[REDACTED]" for it. In an UNEXPORTED
// struct field fmt cannot call its methods and prints a pointer value instead,
// and encoding/json skips the field. No such path prints the contents.
//
// Use Secret for a token or password that is a field of a configuration or
// request struct. Use the *[SecureBuffer] itself for a key that a function
// works with: it can be sealed, truncated, filled and written to, and it is
// what the rest of the library takes. [Secret.Buffer] gets from the first to
// the second.
//
// Methods use a value receiver so fmt and encoding/json pick up the
// redaction whether a field is Secret or *Secret. The value holds a pointer
// to the underlying buffer, so COPIES SHARE ONE BACKING STORE AND ONE
// DESTROY: destroying any copy destroys them all. This is the sharp edge of
// the design — treat a Secret like the *SecureBuffer it wraps, not like a
// self-contained value.
//
// The zero value behaves like a destroyed Secret: access returns
// [ErrDestroyed], redaction still works, nothing panics.
//
// UnmarshalJSON and UnmarshalText are intentionally NOT provided: they would
// silently land plaintext on the GC heap during decoding. Do not unmarshal a
// token into a string, which cannot be wiped, nor into a []byte, which
// encoding/json decodes as base64. Give the field a type of your own whose
// UnmarshalJSON passes the bytes between the quotes to [NewSecret]: those are
// bytes of the document itself, and NewSecret wipes them there. The example
// for NewSecret shows it.
//
// Two Secrets cannot be compared with ==, and a Secret cannot be a map key: that
// would compare which buffer they share and never the contents. The same holds for
// a struct with a Secret in it. Through an interface such code still compiles, and
// panics when it runs: a key in a map[any]T or a [sync.Map], == on two any values,
// [log/slog.Value.Equal]. Use [Secret.ConstantTimeEqual].
//
// s.Buffer().IsDestroyed() reports that a Secret cannot be used. That is true for
// the zero value, and also after Destroy and [WipeAllSecrets]. To tell "never set"
// from those, keep a *Secret or a bool.
type Secret struct {
	_   [0]func() // disallow ==; first, because at the end it would add padding
	buf *SecureBuffer
}

// NewSecret copies b into hardened memory and returns the Secret. b is wiped
// after the copy (defense-in-depth) — the caller must not reuse it, and it must
// not be a slice borrowed from a buffer that is still needed.
//
// As with [NewBuffer], b is wiped whether this call succeeds or fails.
//
// Errors are those of [NewBuffer]: empty input, allocation or mlock failure
// ([ErrLockBudget] over the lock budget), [ErrNoSecureMemory] on platforms
// without secure memory unless [WithInsecureFallback] is passed, and [ErrWiped] if a [WipeAllSecrets]
// reached it during the construction.
func NewSecret(b []byte, opts ...Option) (Secret, error) {
	buf, err := NewBuffer(b, opts...)
	if err != nil {
		return Secret{}, err
	}
	return Secret{buf: buf}, nil
}

// WithBytes calls fn with the secret's bytes. The slice is valid only for
// the duration of fn and must not be retained — see [SecureBuffer.WithBytes]
// for the full borrowing contract (locking, non-reentrancy).
//
// Returns [ErrDestroyed] on a zero-value or destroyed Secret, and [ErrWiped],
// which wraps it, after [WipeAllSecrets].
func (s Secret) WithBytes(fn func([]byte)) error {
	return s.buf.WithBytes(fn)
}

// WithBytesErr calls fn with the secret's bytes and returns fn's error. It
// follows the contract of [SecureBuffer.WithBytesErr], including the errors it
// returns without calling fn: [ErrDestroyed] for a zero-value or destroyed
// Secret, [ErrWiped], and [ErrSealed].
func (s Secret) WithBytesErr(fn func([]byte) error) error {
	return s.buf.WithBytesErr(fn)
}

// Buffer returns the buffer that holds the secret, for a function that takes a
// *SecureBuffer, such as the constructors of the httpauth subpackage, and for
// the operations Secret does not have, such as [SecureBuffer.Seal].
//
// It is the same buffer, not a copy: whatever is done to one is done to the
// other, and destroying either destroys both. Destroy it once, through
// whichever of the two you own.
//
// Buffer never returns nil. For the zero-value Secret it returns a destroyed
// buffer, whose methods report [ErrDestroyed].
func (s Secret) Buffer() *SecureBuffer {
	if s.buf == nil {
		return new(SecureBuffer) // its zero value is a destroyed buffer
	}
	return s.buf
}

// ConstantTimeEqual reports whether s and other hold the same bytes, in
// constant time with respect to the contents — the same name and guarantee
// as [SecureBuffer.ConstantTimeEqual]. Differing lengths return false
// immediately — the length itself is not concealed. Two Secrets sharing one
// backing store (value copies of each other) are equal without comparing
// bytes.
//
// The error says why the contents could not be read: [ErrDestroyed] when
// either Secret is destroyed or the zero value, [ErrWiped] after
// [WipeAllSecrets], [ErrSealed] when either is sealed. The result is then
// false, but it is not an answer: check the error first, or a sealed secret
// reads as a wrong one.
func (s Secret) ConstantTimeEqual(other Secret) (bool, error) {
	if s.buf == nil || other.buf == nil {
		return false, ErrDestroyed
	}
	if s.buf == other.buf {
		// Same backing store — trivially equal if still accessible. Comparing
		// through nested WithBytes here would read-lock the same buffer twice,
		// which the borrowing contract forbids (writer-preference deadlock).
		err := s.buf.WithBytes(func([]byte) {})
		return err == nil, err
	}
	// Acquire the two read locks in a FIXED GLOBAL ORDER. Taking them in
	// argument order is an ABBA deadlock: a.ConstantTimeEqual(b) and
	// b.ConstantTimeEqual(a) running concurrently grab them in opposite
	// directions, and because the lock is writer-preferring a read acquire
	// blocks behind any queued writer — so each holds one and waits forever for
	// the other, wedging Destroy and WipeAllSecrets on both buffers with them.
	//
	// Ordered by janitorKey, which is a process-unique counter (see the janitor)
	// rather than an address: it is stable for the buffer's whole lifetime and
	// does not assume anything about where the GC keeps objects.
	//
	// Swapping the operands is safe because equality is symmetric.
	first, second := s.buf, other.buf
	if first.janitorKey > second.janitorKey {
		first, second = second, first
	}
	equal := false
	err := first.WithBytesErr(func(a []byte) error {
		return second.WithBytesErr(func(b []byte) error {
			if len(a) == len(b) {
				equal = subtle.ConstantTimeCompare(a, b) == 1
			}
			return nil
		})
	})
	return equal && err == nil, err
}

// WriteTo implements [io.WriterTo]. It writes the PLAINTEXT secret to w —
// this is the deliberate egress path, for handing the secret to a socket,
// pipe, or child process stdin. See [SecureBuffer.WriteTo] for the locking
// and wiping contract. Do not point it at a log.
func (s Secret) WriteTo(w io.Writer) (int64, error) {
	return s.buf.WriteTo(w)
}

// Destroy wipes and releases the underlying buffer. Every value copy of this
// Secret shares that buffer, so all of them are destroyed with it.
// Destroying a zero-value or already-destroyed Secret is a no-op returning
// nil (idempotent, matching [SecureBuffer.Destroy]).
func (s Secret) Destroy() error {
	return s.buf.Destroy()
}

// Format implements [fmt.Formatter], so that verbs that are not for strings,
// such as %d, print "[REDACTED]" too. fmt never asks the value for %T and %p:
// they print the type, and an address.
func (s Secret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (s Secret) String() string { return redacted }

// GoString implements [fmt.GoStringer], covering the %#v verb.
// It always returns "[REDACTED]".
func (s Secret) GoString() string { return redacted }

// MarshalText implements [encoding.TextMarshaler].
// It always returns "[REDACTED]" — a Secret never serializes its contents.
func (s Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalJSON implements json.Marshaler.
// It always returns the JSON string "[REDACTED]".
func (s Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// LogValue implements [slog.LogValuer]. It always returns "[REDACTED]".
func (s Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

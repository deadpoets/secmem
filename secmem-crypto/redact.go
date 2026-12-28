package secmemcrypto

// redact.go makes the key types redact themselves under every formatting and
// logging path, as the core's redact.go does its buffers; MLDSASigner's methods
// are in mldsa.go. Without them fmt prints the fields by reflection: the
// buffer's address and the public key, nothing secret, but no sign either that
// the value holds a key.
//
// The receivers are VALUES, as in the core, so that a pointer and an accidental
// dereference both redact; fmt prints a nil pointer as <nil>. The methods read no
// fields, so they never lock and are safe inside a WithSeed callback. The copy a
// value receiver makes is an alias of the key: every field that changes, or has
// to be shared, is behind a pointer. go vet's copylocks check holds the types to
// that, which is why MLDSASigner has its mutex behind one.
//
// The limits are fmt's, and the core's types share them. It answers %T and %p
// itself, and reports a misuse that go vet finds too (%w for a value that is not
// an error, %p for one that is not a pointer) by printing the fields. It does the
// same for a key held by value in another struct's unexported field under a verb
// like %s. What shows then is the public key and addresses, nothing secret.

import (
	"fmt"
	"io"
	"log/slog"
)

// redacted is what the core's types print.
const redacted = "[REDACTED]"

// --- Ed25519Signer ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (s Ed25519Signer) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (s Ed25519Signer) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb (%v, %s, %x, %+v, %#v, ...)
// prints "[REDACTED]".
func (s Ed25519Signer) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", signer) redacts.
func (s Ed25519Signer) LogValue() slog.Value { return slog.StringValue(redacted) }

// --- ECDSASigner ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (s ECDSASigner) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (s ECDSASigner) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb (%v, %s, %x, %+v, %#v, ...)
// prints "[REDACTED]".
func (s ECDSASigner) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", signer) redacts.
func (s ECDSASigner) LogValue() slog.Value { return slog.StringValue(redacted) }

// --- RSASigner ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (s RSASigner) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (s RSASigner) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb (%v, %s, %x, %+v, %#v, ...)
// prints "[REDACTED]".
func (s RSASigner) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", signer) redacts.
func (s RSASigner) LogValue() slog.Value { return slog.StringValue(redacted) }

// --- X25519Key ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (k X25519Key) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (k X25519Key) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb (%v, %s, %x, %+v, %#v, ...)
// prints "[REDACTED]".
func (k X25519Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", key) redacts.
func (k X25519Key) LogValue() slog.Value { return slog.StringValue(redacted) }

// --- MLKEM768Key ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (k MLKEM768Key) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (k MLKEM768Key) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb (%v, %s, %x, %+v, %#v, ...)
// prints "[REDACTED]".
func (k MLKEM768Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", key) redacts.
func (k MLKEM768Key) LogValue() slog.Value { return slog.StringValue(redacted) }

// --- MLKEM1024Key ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (k MLKEM1024Key) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (k MLKEM1024Key) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb (%v, %s, %x, %+v, %#v, ...)
// prints "[REDACTED]".
func (k MLKEM1024Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", key) redacts.
func (k MLKEM1024Key) LogValue() slog.Value { return slog.StringValue(redacted) }

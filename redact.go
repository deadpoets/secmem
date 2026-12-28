// redact.go makes SecureBuffer, SecureArena, and ArenaSlot redact themselves
// under every formatting and logging path.
//
// Each of these types reaches its state through a pointer, and the state holds
// the region as addresses, not as slices (see hiddenBytes), so reflection finds
// no way to the contents; the methods make the output say what it is.
// Implementing fmt.Formatter routes every fmt verb through the same fixed
// redaction; Stringer, GoStringer and slog.LogValuer cover callers that look for
// those. In an unexported struct field fmt cannot call any of them and prints
// by reflection: the pointer value, or, for a field held by value under a verb
// that does not fit a pointer (%s, %q), the fields of the state. Those are
// addresses, lengths, flags, and a sealed buffer's nonce and tag, none of them
// secret.
//
// The redaction is the fixed "[REDACTED]" constant already used by [Secret] —
// it reads no fields, so it never locks, never touches the guarded region, and
// is safe to call even from inside a WithBytes/WithBytesErr callback.
//
// All three use VALUE receivers so both the pointer and an accidental
// dereference redact — a value copy would otherwise escape these
// pointer-receiver-only APIs and fall through to raw reflection. The methods
// read no fields, and the copy a value receiver makes is cheap and harmless:
// SecureBuffer and SecureArena are one pointer to their shared state (a copy
// is an alias, see their type docs), and an ArenaSlot is a handle.
package secmem

import (
	"fmt"
	"io"
	"log/slog"
)

// --- SecureBuffer ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (s SecureBuffer) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (s SecureBuffer) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb (%v, %s, %x, %+v, %#v, ...)
// emits the redaction instead of reflecting into the guarded struct.
func (s SecureBuffer) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", buf) redacts.
func (s SecureBuffer) LogValue() slog.Value { return slog.StringValue(redacted) }

// --- ArenaSlot ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (s ArenaSlot) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (s ArenaSlot) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb redacts.
func (s ArenaSlot) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", slot) redacts.
func (s ArenaSlot) LogValue() slog.Value { return slog.StringValue(redacted) }

// --- SecureArena ---

// String implements [fmt.Stringer]. It always returns "[REDACTED]".
func (a SecureArena) String() string { return redacted }

// GoString implements [fmt.GoStringer], so %#v also redacts.
func (a SecureArena) GoString() string { return redacted }

// Format implements [fmt.Formatter], so every verb redacts.
func (a SecureArena) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements [slog.LogValuer], so slog.Any("key", arena) redacts.
func (a SecureArena) LogValue() slog.Value { return slog.StringValue(redacted) }

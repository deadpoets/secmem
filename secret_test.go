package secmem

import (
	"bytes"
	"encoding"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// Compile-time proof the leak-safe surface is actually wired to the
// interfaces fmt, encoding/json, and log/slog dispatch on.
var (
	_ fmt.Stringer           = Secret{}
	_ fmt.GoStringer         = Secret{}
	_ fmt.Formatter          = Secret{}
	_ encoding.TextMarshaler = Secret{}
	_ json.Marshaler         = Secret{}
	_ slog.LogValuer         = Secret{}
	_ io.WriterTo            = Secret{}
)

const secretPlaintext = "hunter2-super-secret-token"

func mustSecret(t *testing.T) Secret {
	t.Helper()
	s, err := NewSecret([]byte(secretPlaintext))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewSecret: %v", err)
	}
	return s
}

// TestNewSecret_CopiesAndWipesInput verifies the ingest contract: the secret
// round-trips, and the caller's slice is zeroed after the call.
func TestNewSecret_CopiesAndWipesInput(t *testing.T) {
	t.Parallel()
	input := []byte(secretPlaintext)
	s, err := NewSecret(input)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewSecret: %v", err)
	}
	defer func() { _ = s.Destroy() }()

	for i, v := range input {
		if v != 0 {
			t.Fatalf("input byte %d = %#x, want 0 (input must be wiped)", i, v)
		}
	}
	if err := s.WithBytes(func(b []byte) {
		if !bytes.Equal(b, []byte(secretPlaintext)) {
			t.Errorf("contents = %q, want %q", b, secretPlaintext) //nolint:secmem-lint // diagnostic on failure only; the contents are a test fixture, not a secret
		}
	}); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("WithBytes: %v", err)
	}
}

// TestNewSecret_EmptyInput verifies the NewBuffer validation propagates.
func TestNewSecret_EmptyInput(t *testing.T) {
	t.Parallel()
	if _, err := NewSecret(nil); err == nil {
		t.Fatal("NewSecret(nil) succeeded, want error")
	}
}

// TestSecret_NeverLeaksThroughFormatting drives every fmt path a Secret can
// take — direct, pointer, struct field, %v/%s/%+v/%#v — and asserts the
// plaintext never appears and the sentinel always does.
func TestSecret_NeverLeaksThroughFormatting(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	defer func() { _ = s.Destroy() }()

	type wrapper struct {
		Name  string
		Token Secret
		Ptr   *Secret
	}
	w := wrapper{Name: "db", Token: s, Ptr: &s}

	// Route through any so the verb dispatches at runtime exactly as a caller's
	// would (fmt still invokes String/Format/GoString), while the static
	// analyzer cannot fold "%s of a Stringer" into a direct String() call —
	// which would defeat the very path under test.
	sf := func(format string, v any) string { return fmt.Sprintf(format, v) }
	outputs := map[string]string{
		"%v direct":     sf("%v", s),
		"%s direct":     sf("%s", s),
		"%#v direct":    sf("%#v", s),
		"%v pointer":    sf("%v", &s),
		"%s pointer":    sf("%s", &s),
		"%v struct":     sf("%v", w),
		"%+v struct":    sf("%+v", w),
		"%#v struct":    sf("%#v", w),
		"Sprint":        fmt.Sprint(any(s)),
		"string concat": s.String(),
	}
	// Every verb, not only the ones for strings. fmt does not ask the value for
	// %T and %p, and %w is only for Errorf; none of them reaches the contents.
	for _, verb := range "vtbcdoOqxXUeEfFgGs" {
		for _, flag := range []string{"", "+", "#", " ", "0", "-20", ".3"} {
			f := "%" + flag + string(verb)
			outputs[f+" direct"] = sf(f, s)
			outputs[f+" struct"] = sf(f, struct{ Token Secret }{s})
			outputs[f+" slice"] = sf(f, []Secret{s})
			outputs[f+" pointer"] = sf(f, &s)
		}
	}
	for name, out := range outputs {
		if strings.Contains(out, secretPlaintext) {
			t.Errorf("%s leaked the plaintext: %q", name, out)
		}
		if !strings.Contains(out, redacted) {
			t.Errorf("%s did not contain the sentinel: %q", name, out)
		}
	}
}

// TestSecret_NeverLeaksThroughMarshalling covers encoding/json and
// encoding.TextMarshaler, on both value and pointer fields.
func TestSecret_NeverLeaksThroughMarshalling(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	defer func() { _ = s.Destroy() }()

	type payload struct {
		Token Secret  `json:"token"`
		Ptr   *Secret `json:"ptr"`
	}
	out, err := json.Marshal(payload{Token: s, Ptr: &s})
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("json.Marshal: %v", err)
	}
	if bytes.Contains(out, []byte(secretPlaintext)) {
		t.Fatalf("json.Marshal leaked the plaintext: %s", out)
	}
	want := `{"token":"[REDACTED]","ptr":"[REDACTED]"}`
	if string(out) != want {
		t.Errorf("json.Marshal = %s, want %s", out, want)
	}

	txt, err := s.MarshalText()
	if err != nil || string(txt) != redacted {
		skipIfLockRefused(t, err)
		t.Errorf("MarshalText = %q, %v; want %q, nil", txt, err, redacted)
	}
}

// TestSecret_GobEncodeDoesNotLeak closes the one serialization case the others
// miss: gob. Unlike fmt/json/slog, Secret does not implement gob.GobEncoder, so
// gob reflects over its fields. This proves reflection cannot reach the
// plaintext — it is not held in a gob-reachable (exported) field — so an encode
// of a Secret produces no bytes containing the plaintext, whether encoded
// directly, by pointer, or nested in a surrounding struct.
//
// The contract is "gob cannot serialize the secret material", satisfied here by
// construction. gob also refuses a type with no exported fields outright; that
// refusal is itself a safe outcome (nothing is emitted). Either way the
// plaintext must never appear in the output. A future refactor that added an
// exported field aliasing the secret would fail this test.
func TestSecret_GobEncodeDoesNotLeak(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	defer func() { _ = s.Destroy() }()

	assertNoPlaintext := func(name string, encode func(*gob.Encoder) error) {
		var buf bytes.Buffer
		// An encode error (e.g. "type has no exported fields") is acceptable: it
		// means nothing was serialized. A success must be plaintext-free.
		if err := encode(gob.NewEncoder(&buf)); err == nil && bytes.Contains(buf.Bytes(), []byte(secretPlaintext)) {
			skipIfLockRefused(t, err)
			t.Errorf("%s: gob output contains the plaintext secret", name)
		}
	}

	assertNoPlaintext("direct", func(e *gob.Encoder) error { return e.Encode(s) })
	assertNoPlaintext("pointer", func(e *gob.Encoder) error { return e.Encode(&s) })
	assertNoPlaintext("nested", func(e *gob.Encoder) error {
		return e.Encode(struct{ Token Secret }{Token: s})
	})
}

// TestSecret_NeverLeaksThroughSlog logs a Secret through a real slog logger
// and asserts the record carries the sentinel, not the plaintext.
func TestSecret_NeverLeaksThroughSlog(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	defer func() { _ = s.Destroy() }()

	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	logger.Info("connecting", "token", s)

	out := buf.String()
	if strings.Contains(out, secretPlaintext) {
		t.Fatalf("slog leaked the plaintext: %q", out)
	}
	if !strings.Contains(out, redacted) {
		t.Errorf("slog output missing the sentinel: %q", out)
	}
}

// TestSecret_Equal covers the constant-time comparison semantics.
func TestSecret_Equal(t *testing.T) {
	t.Parallel()

	a := mustSecret(t)
	defer func() { _ = a.Destroy() }()
	b := mustSecret(t)
	defer func() { _ = b.Destroy() }()

	other, err := NewSecret([]byte("a-different-secret-entirely"))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewSecret: %v", err)
	}
	defer func() { _ = other.Destroy() }()

	short, err := NewSecret([]byte("short"))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewSecret: %v", err)
	}
	defer func() { _ = short.Destroy() }()

	copyOfA := a // value copy shares the backing store
	for _, tc := range []struct {
		name  string
		other Secret
		want  bool
	}{
		{"same contents, distinct backings", b, true},
		{"itself", a, true},
		{"a copy sharing the backing", copyOfA, true},
		{"different contents", other, false},
		{"different lengths", short, false},
	} {
		for _, pair := range [][2]Secret{{a, tc.other}, {tc.other, a}} {
			if got, err := pair[0].ConstantTimeEqual(pair[1]); got != tc.want || err != nil {
				t.Errorf("%s: ConstantTimeEqual = (%v, %v), want (%v, nil)", tc.name, got, err, tc.want)
			}
		}
	}
}

// TestSecret_Equal_Inaccessible: a Secret whose contents cannot be read must
// say so, whichever side of the comparison it is on. A bare false would tell
// a caller that the password was wrong.
func TestSecret_Equal_Inaccessible(t *testing.T) {
	t.Parallel()
	live := mustSecret(t)
	defer func() { _ = live.Destroy() }()
	destroyed := mustSecret(t)
	if err := destroyed.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	sealed := mustSecret(t)
	defer func() { _ = sealed.Destroy() }()
	if err := sealed.Buffer().Seal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Seal: %v", err)
	}
	for _, tc := range []struct {
		name string
		s    Secret
		want error
	}{
		{"zero value", Secret{}, ErrDestroyed},
		{"destroyed", destroyed, ErrDestroyed},
		{"sealed", sealed, ErrSealed},
	} {
		for _, pair := range [][2]Secret{{live, tc.s}, {tc.s, live}, {tc.s, tc.s}} {
			if got, err := pair[0].ConstantTimeEqual(pair[1]); got || !errors.Is(err, tc.want) {
				t.Errorf("%s: ConstantTimeEqual = (%v, %v), want (false, %v)", tc.name, got, err, tc.want)
			}
		}
	}
}

// TestSecret_WithBytesErr verifies that fn sees the contents, that its error
// comes back, and that fn does not run on a Secret with nothing to show.
func TestSecret_WithBytesErr(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	defer func() { _ = s.Destroy() }()
	errFn := errors.New("fn failed")
	err := s.WithBytesErr(func(b []byte) error {
		if !bytes.Equal(b, []byte(secretPlaintext)) {
			t.Error("fn did not see the contents")
		}
		return errFn
	})
	if !errors.Is(err, errFn) {
		t.Errorf("WithBytesErr = %v, want fn's error", err)
	}
	if err := (Secret{}).WithBytesErr(func([]byte) error { t.Error("fn ran on the zero value"); return nil }); !errors.Is(err, ErrDestroyed) {
		t.Errorf("zero value: WithBytesErr = %v, want ErrDestroyed", err)
	}
}

// TestSecret_BufferIsShared pins the ownership rule: Buffer is the Secret's
// own buffer, so a change or a Destroy through one is seen through the other.
func TestSecret_BufferIsShared(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	defer func() { _ = s.Destroy() }()
	buf := s.Buffer()
	if s.Buffer() != buf {
		t.Error("two calls of Buffer return different buffers")
	}
	if err := buf.SetByteAt(0, 'H'); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("SetByteAt: %v", err)
	}
	if err := s.WithBytes(func(b []byte) {
		if b[0] != 'H' {
			t.Error("a write through Buffer is not seen through the Secret")
		}
	}); err != nil {
		t.Fatalf("WithBytes: %v", err)
	}
	if err := buf.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if err := s.WithBytes(func([]byte) {}); !errors.Is(err, ErrDestroyed) {
		t.Errorf("after Buffer().Destroy(): WithBytes = %v, want ErrDestroyed", err)
	}
	if err := s.Destroy(); err != nil {
		t.Errorf("second Destroy, through the Secret = %v, want nil", err)
	}
}

// TestSecret_BufferOfTheZeroValue: Buffer of the zero Secret has to be safe
// wherever a *SecureBuffer is, printing included, which a nil one is not.
func TestSecret_BufferOfTheZeroValue(t *testing.T) {
	t.Parallel()
	buf := (Secret{}).Buffer()
	if buf == nil {
		t.Fatal("Buffer of the zero Secret is nil")
	}
	if !buf.IsDestroyed() || buf.Len() != 0 {
		t.Errorf("IsDestroyed = %v, Len = %d; want a destroyed buffer", buf.IsDestroyed(), buf.Len())
	}
	if got := buf.String(); got != redacted {
		t.Errorf("String = %q", got)
	}
	_, copyErr := buf.CopyOut(make([]byte, 1), 0)
	for name, err := range map[string]error{
		"WithBytes": buf.WithBytes(func([]byte) {}), "CopyOut": copyErr, "Seal": buf.Seal(), "Truncate": buf.Truncate(0),
	} {
		if !errors.Is(err, ErrDestroyed) {
			t.Errorf("%s = %v, want ErrDestroyed", name, err)
		}
	}
	if err := buf.Destroy(); err != nil {
		t.Errorf("Destroy = %v, want nil", err)
	}
}

// TestSecret_WriteTo verifies the deliberate plaintext egress path.
func TestSecret_WriteTo(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	defer func() { _ = s.Destroy() }()

	var sink bytes.Buffer
	n, err := s.WriteTo(&sink)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("WriteTo: %v", err)
	}
	if n != int64(len(secretPlaintext)) || sink.String() != secretPlaintext {
		t.Errorf("WriteTo wrote %d bytes %q, want %d bytes %q",
			n, sink.String(), len(secretPlaintext), secretPlaintext)
	}
}

// TestSecret_CopiesShareDestroy pins the documented sharp edge: destroying a
// value copy destroys the original too.
func TestSecret_CopiesShareDestroy(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	copyOfS := s

	if err := copyOfS.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy via copy: %v", err)
	}
	if err := s.WithBytes(func([]byte) {}); !errors.Is(err, ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Errorf("WithBytes on original after copy.Destroy() = %v, want ErrDestroyed", err)
	}
	// Idempotent across copies.
	if err := s.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("second Destroy via original = %v, want nil", err)
	}
}

// TestSecret_ZeroValue verifies the zero value behaves like a destroyed
// Secret: no panics, access refused, redaction intact.
func TestSecret_ZeroValue(t *testing.T) {
	t.Parallel()
	var s Secret

	if err := s.WithBytes(func([]byte) {}); !errors.Is(err, ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Errorf("zero WithBytes = %v, want ErrDestroyed", err)
	}
	if _, err := s.WriteTo(io.Discard); !errors.Is(err, ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Errorf("zero WriteTo = %v, want ErrDestroyed", err)
	}
	if err := s.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("zero Destroy = %v, want nil (idempotent no-op)", err)
	}
	if s.String() != redacted || s.GoString() != redacted {
		t.Error("zero value redaction broken")
	}
	if v := s.LogValue(); v.String() != redacted {
		t.Errorf("zero LogValue = %q, want %q", v.String(), redacted)
	}
}

// TestSecret_RedactionIgnoresState verifies the sentinel is identical before
// and after Destroy — lifecycle state is not inferable from the redacted form.
func TestSecret_RedactionIgnoresState(t *testing.T) {
	t.Parallel()
	s := mustSecret(t)
	before := fmt.Sprintf("%v %#v %s", s, s, s)
	if err := s.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}
	after := fmt.Sprintf("%v %#v %s", s, s, s)
	if before != after {
		t.Errorf("redacted form changed across Destroy: %q -> %q", before, after)
	}
}

// TestSecret_ConstantTimeEqual_AcquiresInKeyOrder pins the acquisition ORDER,
// which is the property that makes the ABBA deadlock impossible.
//
// Taking the two read locks in argument order deadlocks:
// a.ConstantTimeEqual(b) and b.ConstantTimeEqual(a) running concurrently take
// them in opposite directions. Read locks are shared, so the cycle needs a
// writer queued on each buffer — which this package's writer-preferring lock
// makes routine, since a Destroy or an emergency wipe is enough.
//
// The deadlock itself is not what is asserted here. Reproducing it needs both
// goroutines paused BETWEEN their two acquires, and there is no hook to pause
// them; a stress version of this test passed just as happily against the
// unfixed code, which makes it worthless. The order is directly observable
// instead, and it is the actual fix.
//
// Construction: hold an exclusive lock on the LOWER-keyed buffer, then call
// ConstantTimeEqual with the HIGHER-keyed one as the receiver — so argument
// order and key order disagree.
//
//   - ordered (fixed): the lower-keyed buffer is taken first, blocks
//     immediately, and the higher-keyed buffer is never read-locked at all.
//   - argument order (unfixed): the receiver is read-locked first and STAYS
//     locked while the call blocks on the other one.
//
// So a reader appearing on the higher-keyed buffer is exactly the bug.
func TestSecret_ConstantTimeEqual_AcquiresInKeyOrder(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no secure memory on this platform")
	}
	s1, err := NewSecret([]byte("secret-value-aaaaaaaaaaaaaaaaaaa"))
	if err != nil {
		t.Skipf("NewSecret: %v", err)
	}
	defer func() { _ = s1.buf.Destroy() }()
	s2, err := NewSecret([]byte("secret-value-bbbbbbbbbbbbbbbbbbb"))
	if err != nil {
		t.Skipf("NewSecret: %v", err)
	}
	defer func() { _ = s2.buf.Destroy() }()

	lo, hi := s1, s2
	if lo.buf.janitorKey > hi.buf.janitorKey {
		lo, hi = hi, lo
	}

	// Block the lower-keyed buffer so whichever side is taken first stalls
	// there, holding the state still for inspection.
	lo.buf.mu.lock()
	unlocked := false
	defer func() {
		if !unlocked {
			lo.buf.mu.unlock()
		}
	}()

	started := make(chan struct{})
	returned := make(chan struct{})
	go func() {
		close(started)
		_, _ = hi.ConstantTimeEqual(lo) // receiver is the HIGHER key
		close(returned)
	}()
	<-started

	// Poll: the unfixed order takes the receiver's read lock within
	// microseconds and holds it for the whole blocked call, so a clean window
	// here means the lower-keyed buffer really was taken first.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hi.buf.mu.readers.Load() > 0 {
			lo.buf.mu.unlock()
			unlocked = true
			<-returned
			t.Fatal("ConstantTimeEqual read-locked the higher-keyed buffer first: it acquires in " +
				"argument order, so a concurrent reversed comparison deadlocks (ABBA)")
		}
		select {
		case <-returned:
			t.Fatal("ConstantTimeEqual returned while the lower-keyed buffer was exclusively locked; " +
				"it cannot have taken that lock at all")
		default:
		}
		time.Sleep(time.Millisecond)
	}

	lo.buf.mu.unlock()
	unlocked = true
	<-returned
}

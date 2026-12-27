package secmem

import (
	"bytes"
	"testing"
)

// WriteTo and ReadFrom move the secret through one heap slice and promise to
// wipe it whatever happens. The tests below keep that slice, which a Writer
// and a Reader must not do, and look at it after the call.

// keepingWriter records the slice Write was given, then does what then says.
type keepingWriter struct {
	kept []byte
	saw  []byte // what the slice held during Write
	then func(p []byte) (int, error)
}

func (w *keepingWriter) Write(p []byte) (int, error) {
	w.kept, w.saw = p, bytes.Clone(p)
	return w.then(p)
}

// keepingReader is the same for Read: it fills the slice first.
type keepingReader struct {
	kept []byte
	then func(p []byte) (int, error)
}

func (r *keepingReader) Read(p []byte) (int, error) {
	r.kept = p
	copy(p, destroyWipeSecret)
	return r.then(p)
}

// recovering runs fn and swallows the panic the panicking cases raise.
func recovering(fn func()) {
	defer func() { _ = recover() }()
	fn()
}

func requireTemporaryWiped(t *testing.T, kept []byte) {
	t.Helper()
	if len(kept) != len(destroyWipeSecret) {
		t.Fatalf("the temporary slice is %d bytes, want %d: this test observed nothing", len(kept), len(destroyWipeSecret))
	}
	if i := firstNonZero(kept); i >= 0 {
		t.Errorf("the temporary heap copy was left behind: byte %d is %#x", i, kept[i])
	}
}

func TestWriteTo_WipesItsTemporary(t *testing.T) {
	for name, then := range map[string]func([]byte) (int, error){
		"written":       func(p []byte) (int, error) { return len(p), nil },
		"short write":   func(p []byte) (int, error) { return len(p) / 2, errInjected },
		"writer fails":  func([]byte) (int, error) { return 0, errInjected },
		"writer panics": func([]byte) (int, error) { panic(errInjected) },
	} {
		for suffix, opts := range map[string][]Option{"": nil, ", closed at rest": {WithClosedAtRest()}} {
			t.Run(name+suffix, func(t *testing.T) {
				buf := newDestroyWipeBuffer(t, nil, opts...)
				defer func() { _ = buf.Destroy() }()
				w := &keepingWriter{then: then}
				recovering(func() { _, _ = buf.WriteTo(w) })
				if !bytes.Equal(w.saw, destroyWipeSecret) {
					t.Fatal("the writer was not given the secret, so a wiped slice would prove nothing")
				}
				requireTemporaryWiped(t, w.kept)
			})
		}
	}
}

func TestReadFrom_WipesItsTemporary(t *testing.T) {
	for name, then := range map[string]func(*SecureBuffer, []byte) (int, error){
		"read":          func(_ *SecureBuffer, p []byte) (int, error) { return len(p), nil },
		"reader fails":  func(_ *SecureBuffer, p []byte) (int, error) { return len(p) / 2, errInjected },
		"invalid count": func(_ *SecureBuffer, p []byte) (int, error) { return len(p) + 1, nil },
		"reader panics": func(*SecureBuffer, []byte) (int, error) { panic(errInjected) },
		// ReadFrom holds no lock while it reads, so the buffer can change
		// state meanwhile, and the copy into it is then refused.
		"destroyed meanwhile": func(b *SecureBuffer, p []byte) (int, error) { return len(p), b.Destroy() },
		"sealed meanwhile":    func(b *SecureBuffer, p []byte) (int, error) { return len(p), b.Seal() },
	} {
		t.Run(name, func(t *testing.T) {
			buf := newDestroyWipeBuffer(t, nil)
			defer func() { _ = buf.Destroy() }()
			r := &keepingReader{then: func(p []byte) (int, error) { return then(buf, p) }}
			recovering(func() { _, _ = buf.ReadFrom(r) })
			requireTemporaryWiped(t, r.kept)
		})
	}
}

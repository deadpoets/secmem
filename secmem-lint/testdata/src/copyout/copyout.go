// Package copyout covers E5: CopyOut into memory the function made itself and
// never wipes.
package copyout

import (
	"io"

	"github.com/deadpoets/secmem"
)

func heapSlice(buf *secmem.SecureBuffer, w io.Writer) {
	dst := make([]byte, 32)
	n, _ := buf.CopyOut(dst, 0) // want "secmem-lint: CopyOut copies the secret into dst, ordinary Go memory that this function never wipes; borrow the secret with WithBytes instead, or add `defer secmem.SecureWipe\\(dst\\)`; if the value is public, suppress this with //secmem:allow and the reason"
	_, _ = w.Write(dst[:n])
}

func returned(buf *secmem.SecureBuffer) []byte {
	out := make([]byte, 32)
	_, _ = buf.CopyOut(out[4:], 0) // want `CopyOut copies the secret into out, ordinary Go memory`
	return out
}

func array(buf *secmem.SecureBuffer) {
	var key [32]byte
	_, _ = buf.CopyOut(key[:], 0) // want "defer secmem.SecureWipe\\(key\\[:\\]\\)"
}

func alias(buf *secmem.SecureBuffer) {
	dst := make([]byte, 32)
	head := dst[:16]
	_, _ = buf.CopyOut(head, 0) // want `CopyOut copies the secret into dst,`
}

func throughPointer(buf *secmem.SecureBuffer) {
	var key [32]byte
	kp := &key
	_, _ = buf.CopyOut(kp[:], 0) // want "CopyOut copies the secret into key, .*defer secmem.SecureWipe\\(key\\[:\\]\\)"
}

func unnamed(buf *secmem.SecureBuffer) {
	_, _ = buf.CopyOut(make([]byte, 32), 0) // want `CopyOut copies the secret into a new slice that nothing can wipe; borrow the secret with WithBytes instead`
}

func methodExpression(buf *secmem.SecureBuffer) {
	dst := make([]byte, 32)
	_, _ = (*secmem.SecureBuffer).CopyOut(buf, dst, 0) // want `CopyOut copies the secret into dst,`
}

type copier interface {
	CopyOut(dst []byte, off int) (int, error)
}

func throughInterface(c copier) {
	dst := make([]byte, 32)
	_, _ = c.CopyOut(dst, 0) // want `CopyOut copies the secret into dst,`
}

// loop: two variables assigned from each other must not hang the analyzer.
func loop(buf *secmem.SecureBuffer) {
	var a, b []byte
	a = b
	b = a
	_, _ = buf.CopyOut(a, 0)
}

// --- not reported ---

func intoAnotherBuffer(src, dst *secmem.SecureBuffer) {
	_ = dst.WithBytes(func(d []byte) {
		_, _ = src.CopyOut(d, 0) // ok: secure memory
		tail := d[8:]
		_, _ = src.CopyOut(tail, 0) // ok
	})
}

func wiped(buf *secmem.SecureBuffer, w io.Writer) {
	dst := make([]byte, 32)
	defer secmem.SecureWipe(dst)
	n, _ := buf.CopyOut(dst, 0) // ok
	_, _ = w.Write(dst[:n])
}

func wipedInALiteral(buf *secmem.SecureBuffer) {
	dst := make([]byte, 32)
	defer func() { clear(dst) }()
	_, _ = buf.CopyOut(dst, 0) // ok
}

func wipedArray(buf *secmem.SecureBuffer) {
	var key [32]byte
	defer secmem.SecureWipe(key[:])
	_, _ = buf.CopyOut(key[:], 0) // ok
}

func wipedByLoop(buf *secmem.SecureBuffer) {
	dst := make([]byte, 32)
	_, _ = buf.CopyOut(dst, 0) // ok
	for i := range dst {
		dst[i] = 0
	}
}

func zeroBytes(b []byte) { clear(b) }

func wipedByOwnHelper(buf *secmem.SecureBuffer) {
	dst := make([]byte, 32)
	defer zeroBytes(dst)
	_, _ = buf.CopyOut(dst, 0) // ok
}

func wipe32(k *[32]byte) { clear(k[:]) }

func wipedThroughPointer(buf *secmem.SecureBuffer) {
	var key [32]byte
	defer wipe32(&key)
	_, _ = buf.CopyOut(key[:], 0) // ok
}

type ownKey []byte

func (k ownKey) Wipe() { clear(k) }

func wipedByMethod(buf *secmem.SecureBuffer) {
	key := make(ownKey, 32)
	defer key.Wipe()
	_, _ = buf.CopyOut(key, 0) // ok
}

// movedOn: NewBuffer wipes the slice it is given.
func movedOn(buf *secmem.SecureBuffer) (*secmem.SecureBuffer, error) {
	dst := make([]byte, 32)
	_, _ = buf.CopyOut(dst, 0) // ok
	return secmem.NewBuffer(dst)
}

type holder struct{ scratch []byte }

// callersMemory: who wipes these cannot be seen from here.
func callersMemory(buf *secmem.SecureBuffer, dst []byte, h *holder, get func() []byte) {
	_, _ = buf.CopyOut(dst, 0)       // ok
	_, _ = buf.CopyOut(h.scratch, 0) // ok
	got := get()
	_, _ = buf.CopyOut(got, 0) // ok
	_, _ = buf.CopyOut(nil, 0) // ok: copies nothing
}

func suppressed(buf *secmem.SecureBuffer) {
	dst := make([]byte, 32)
	_, _ = buf.CopyOut(dst, 0) //nolint:secmem-lint // public half
}

// Package localcopy covers E5 for copy and append: borrowed bytes copied into
// memory the closure made itself and never wipes.
package localcopy

import (
	"bytes"
	"io"
	"sync"

	"github.com/deadpoets/secmem"
)

func use(...[]byte) {}

func made(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		x := append([]byte(nil), p...) // want "secmem-lint: append\\(\\) copies borrowed secret bytes into x, ordinary Go memory that this closure never wipes; use the borrowed slice itself, or add `defer func\\(\\) { secmem.SecureWipe\\(x\\) }\\(\\)`; if the value is public, suppress this with //secmem:allow and the reason"
		y := make([]byte, len(p))
		copy(y, p) // want `copy\(\) copies borrowed secret bytes into y, ordinary Go memory`
		var a [32]byte
		copy(a[:], p) // want "defer secmem.SecureWipe\\(a\\[:\\]\\)"
		var z []byte
		z = append(z, p[:4]...)            // want `append\(\) copies borrowed secret bytes into z,`
		var d = append([]byte("k="), p...) // want `append\(\) copies borrowed secret bytes into d,`
		use(x, y, z, d)
	})
}

func unnamed(buf *secmem.SecureBuffer, w io.Writer) {
	_ = buf.WithBytes(func(p []byte) {
		w.Write(append([]byte("AUTH "), p...)) // want `append\(\) copies borrowed secret bytes into a new slice that nothing wipes; use the borrowed slice itself`
		_ = append([]byte(nil), p...)          // want `into a new slice that nothing wipes`
	})
}

func nestedAppend(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		x := append(append([]byte(nil), p...), '\n') // want `append\(\) copies borrowed secret bytes into x,`
		y := append(append([]byte(nil), p...), p...) // want `append\(\) copies borrowed secret bytes into y,`
		use(x, y)
	})
}

func named(p []byte) {
	x := append([]byte(nil), p...) // want `append\(\) copies borrowed secret bytes into x,`
	use(x)
}

func byName(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(named)
	_ = buf.WithBytes(named)
}

// --- not reported ---

func wiped(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		x := append([]byte(nil), p...)
		defer secmem.SecureWipe(x)
		y := make([]byte, len(p))
		defer func() { clear(y) }()
		copy(y, p)
		var a [32]byte
		copy(a[:], p)
		for i := range a {
			a[i] = 0
		}
		z := append(append([]byte(nil), p...), '\n')
		clear(z)
		w := make([]byte, 0, 64)
		defer secmem.SecureWipe(w[:cap(w)])
		v := append(w, p...)
		use(x, y, v)
	})
}

// movedOn: the constructors wipe the slice they are given.
func movedOn(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		b, _ := secmem.NewBuffer(append([]byte(nil), p...))
		defer b.Destroy()
		x := make([]byte, len(p))
		copy(x, p)
		s, _ := secmem.NewSecret(x)
		defer s.Destroy()
	})
}

func secureDestination(src, dst *secmem.SecureBuffer) {
	_ = src.WithBytes(func(p []byte) {
		copy(p, p[4:])
		_ = append(p[:0], p[4:]...)
		_ = dst.WithBytes(func(d []byte) {
			tail := d[4:]
			copy(tail, p)
			d = append(d[:0], p...)
		})
	})
}

func notTheSecret(buf *secmem.SecureBuffer, other []byte) {
	_ = buf.WithBytes(func(p []byte) {
		x := append([]byte(nil), other...)
		x = append(x, byte(len(p)))
		copy(x, other)
		parts := [][]byte{}
		parts = append(parts, p) // the slice itself, not its bytes
		var none []byte
		copy(none, p) // copies nothing
		use(x, parts[0], none)
	})
}

var (
	outer []byte
	kept  sync.Map
)

type holder struct{ b []byte }

// escapes: a copy that also leaves the closure is reported once, where it does.
func escapes(buf *secmem.SecureBuffer, ch chan []byte) {
	_ = buf.WithBytes(func(p []byte) {
		x := make([]byte, len(p))
		copy(x, p)
		outer = x // want `borrowed secret bytes assigned to a variable outside the closure`
		y := append([]byte(nil), p...)
		ch <- y                           // want `borrowed secret bytes sent to a channel`
		outer = append([]byte(nil), p...) // want `borrowed secret bytes assigned to a variable outside the closure`
		z := append([]byte(nil), p...)
		go use(z)                         // want `borrowed secret bytes handed to a goroutine`
		go use(append([]byte(nil), p...)) // want `borrowed secret bytes handed to a goroutine`
		s := append([]byte(nil), p...)
		kept.Store("k", s)                         // want `borrowed secret bytes passed to sync.Map.Store`
		_ = string(append([]byte(nil), p...))      // want `string\(\) copies borrowed secret bytes`
		_ = bytes.Clone(append([]byte(nil), p...)) // want `borrowed secret bytes passed to bytes.Clone`
	})
	_ = buf.WithBytes(func(p []byte) {
		x := append([]byte(nil), p...)
		alias := x[1:]
		var h holder
		h.b = alias
		ch <- h.b // want `borrowed secret bytes sent to a channel`
	})
}

// notFollowed: a field, an element, a loop that copies byte by byte, and a
// conversion to an array.
func notFollowed(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		var h holder
		h.b = append([]byte(nil), p...)
		d := make([]byte, len(p))
		for i := range p {
			d[i] = p[i]
		}
		k := [32]byte(p)
		k2 := *(*[32]byte)(p)
		use(h.b, d, k[:], k2[:])
	})
}

func suppressed(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		id := append([]byte(nil), p[:4]...) //nolint:secmem-lint // the key id is not secret
		use(id)
	})
}

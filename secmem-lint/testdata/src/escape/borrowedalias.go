package escape

import (
	"encoding/binary"

	"github.com/deadpoets/secmem"
)

// The decrypt-into pattern through a local variable that is written more than
// once: it stays a window onto the other buffer.
func intoBorrowedWindow(src, dst *secmem.SecureBuffer) {
	_ = src.WithBytes(func(p []byte) {
		_ = dst.WithBytes(func(q []byte) {
			out := q[:0]
			out = append(out, "k="...)
			out = append(out, p...) // ok
			copy(out, p)            // ok

			rest := q
			n := copy(rest, p) // ok
			rest = rest[n:]
			copy(rest, p) // ok

			tail := append(q[:0], p...)
			copy(tail, p) // ok

			_ = append(append(q[:0], 'k'), p...) // ok
		})
	})
}

// A borrowed slice has no spare capacity, so an append to all of it always
// moves to the heap, however the slice is reached.
func intoFullBorrowed(src, dst *secmem.SecureBuffer) {
	_ = src.WithBytes(func(p []byte) {
		_ = dst.WithBytes(func(q []byte) {
			_ = append(q, p...)              // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
			_ = append(q[4:], p...)          // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
			_ = append(q[:0:0], p...)        // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
			_ = append(append(q, 'k'), p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`

			rest := q
			rest = rest[4:]
			_ = append(rest, p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`

			w := q[:0]
			_ = append(w[:0:0], p...)    // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
			w = append(w[:0:0], p...)    // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
			all := q[:len(q)]            // the same as q
			all = append(all, p...)      // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
			_ = append(q[:len(p)], p...) // ok, for all the source tells
		})
	})
}

// Windows that have room, or may have.
func intoRoomyBorrowed(src, dst *secmem.SecureBuffer, slot *secmem.ArenaSlot, n int) {
	_ = src.WithBytes(func(p []byte) {
		_ = dst.WithBytes(func(q []byte) {
			_ = append(q[:0:32], p...)     // ok
			_ = append(q[32:32:64], p...)  // ok
			_ = append(q[:0:len(q)], p...) // ok

			w := q[:0]
			w = append(w, "k="...)
			_ = append(w[:len(w)], p...) // ok

			q = append(q[:0], "k="...)
			q = append(q, p...) // ok
		})
		_ = slot.WithBytes(func(q []byte) {
			for range n {
				q = q[:0]
				q = append(q, p...) // ok
			}
		})
		_ = dst.WithBytes(func(q []byte) {
			_ = append(q[:n:n], p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
			q = q[4:]
			w := q
			q = w
			_ = append(q, p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
		})
	})
}

// The limits the README names: a window declared in the outer borrow is reported,
// its parameter is not, and an append of public bytes to the secret is not seen.
func borrowedAliasLimits(src, dst *secmem.SecureBuffer) {
	_ = dst.WithBytes(func(q []byte) {
		out := q[:0]
		_ = src.WithBytes(func(p []byte) {
			out = append(out, p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
			_ = append(q[:0], p...) // ok
			_ = append(p, '\n')
		})
	})
}

func notOnlyBorrowed(src, dst *secmem.SecureBuffer, callers []byte, cond bool) {
	_ = src.WithBytes(func(p []byte) {
		_ = dst.WithBytes(func(q []byte) {
			out := q[:0]
			if cond {
				out = callers
			}
			copy(out, p) // want `copy\(\) moves borrowed secret bytes out of the closure`

			// q is full, so the first append moves it to the heap.
			grown := q
			grown = append(grown, p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`

			none := q[:0:0]
			none = append(none, p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`

			var heap []byte
			if cond {
				heap = q[:0]
			}
			heap = append(heap, p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
		})
	})
}

func nestedAppend(buf *secmem.SecureBuffer, callers []byte, n int) {
	_ = buf.WithBytes(func(p []byte) {
		x := make([]byte, 0, n)
		x = append(append(x, 'k'), p...) // want `append\(\) copies borrowed secret bytes into x, ordinary Go memory`

		y := make([]byte, 0, n)
		y = append(append(y, 'k'), p...) // ok
		clear(y)

		_ = append(append(callers, 'k'), p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
	})
}

// framing: the shapes the README names as reported although nothing leaves,
// and how to write them instead.
func framing(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		frame := make([]byte, 4+len(p))
		defer secmem.SecureWipe(frame)
		binary.BigEndian.PutUint32(frame, uint32(len(p)))
		copy(frame[4:], p) // ok
		body := frame[4:]
		copy(body, p) // want `copy\(\) moves borrowed secret bytes out of the closure`

		returned := binary.BigEndian.AppendUint32(nil, uint32(len(p)))
		returned = append(returned, p...) // want `append\(\) copies borrowed secret bytes into a slice outside the closure`
	})
}

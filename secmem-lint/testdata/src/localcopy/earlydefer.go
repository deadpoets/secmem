package localcopy

import "github.com/deadpoets/secmem"

// A deferred call evaluates its argument at the defer statement, and SecureWipe
// wipes only the length it is given. A defer that stands before an append
// misses what the append adds.
func deferBeforeAppend(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		msg := make([]byte, 0, 64)
		defer secmem.SecureWipe(msg)
		msg = append(msg, "Bearer "...)
		msg = append(msg, p...) // want "append\\(\\) copies borrowed secret bytes into msg, .* or add `defer func\\(\\) { secmem.SecureWipe\\(msg\\) }\\(\\)`"

		var none []byte
		defer secmem.SecureWipe(none)
		none = append(none, p...) // want `into none,`

		full := make([]byte, len(p))
		defer secmem.SecureWipe(full)
		copy(full, p)
		full = append(full, p...) // want `into full,`

		empty := make([]byte, 0, 64)
		defer secmem.SecureWipe(empty)
		empty = append(empty[:0], p...) // want `into empty,`

		nothing := make([]byte, 64)
		defer secmem.SecureWipe(nothing[:0])
		nothing = append(nothing[:0], p...) // want `into nothing,`

		nested := make([]byte, 0, 64)
		defer clear(nested)
		nested = append(append(nested, 'k'), p...) // want `into nested,`

		replaced := make([]byte, 64)
		defer secmem.SecureWipe(replaced)
		replaced = append([]byte(nil), p...) // want `into replaced,`

		noCap := []byte{}
		defer secmem.SecureWipe(noCap[:cap(noCap)])
		noCap = append(noCap, p...) // want `into noCap,`

		own := make(ownKey, 0, 64)
		defer own.Wipe()
		own = append(own, p...) // want `into own,`
	})
}

// --- not reported ---

func deferBeforeAppendWipes(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		// The defer has the 64 bytes that the append then writes to.
		out := make([]byte, 64)
		defer secmem.SecureWipe(out)
		out = append(out[:0], p...)

		base := make([]byte, 64)
		defer secmem.SecureWipe(base)
		x := append(base[:4], p...)

		framed := make([]byte, 64)
		defer secmem.SecureWipe(framed)
		framed = append(framed[:0], "Bearer "...)
		framed = append(framed, p...)

		var stack [64]byte
		defer secmem.SecureWipe(stack[:])
		z := append(stack[:0], p...)

		whole := make([]byte, 0, 64)
		defer secmem.SecureWipe(whole[:cap(whole)])
		whole = append(whole, p...)

		sized := make([]byte, 0, 64)
		defer secmem.SecureWipe(sized[:64])
		sized = append(sized, p...)

		var late []byte
		defer func() { secmem.SecureWipe(late) }()
		late = append(late, p...)

		after := append([]byte(nil), p...)
		defer secmem.SecureWipe(after)

		var byPointer ownKey
		defer byPointer.Zero()
		byPointer = ownKey(append([]byte(nil), p...))

		use(out, x, framed, z, whole, sized, late, after, byPointer)
	})
}

func wipeAll(b []byte) { clear(b[:cap(b)]) }

// The bound of the deferred wipe reaches past the length, or the source does
// not settle it.
func deferBeforeAppendBounded(buf *secmem.SecureBuffer, limit int) {
	_ = buf.WithBytes(func(p []byte) {
		constant := make([]byte, 0, limit)
		defer secmem.SecureWipe(constant[:64])
		constant = append(constant, p...)

		product := make([]byte, 0, 2*32)
		defer secmem.SecureWipe(product[:limit])
		product = append(product, p...)

		sum := make([]byte, 0, len(p)+16)
		defer secmem.SecureWipe(sum[:len(p)])
		sum = append(sum, p...)

		// The analyzer does not read wipeAll, and most helpers wipe only the length.
		helper := make([]byte, 0, 64)
		defer wipeAll(helper)
		helper = append(helper, p...) // want `into helper,`

		itsLength := make([]byte, 0, 64)
		defer secmem.SecureWipe(itsLength[:len(itsLength)])
		itsLength = append(itsLength, p...) // want `into itsLength,`

		full := make([]byte, 32)
		defer secmem.SecureWipe(full[:32])
		full = append(full, p...) // want `into full,`

		use(constant, product, sum, helper, itsLength, full)
	})
}

// A defer inside a function literal runs when that literal does, after the append.
func deferInsideDeferred(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		var direct []byte
		defer func() { defer secmem.SecureWipe(direct); use(direct) }()
		direct = append(direct, p...)

		var named []byte
		cleanup := func() { defer secmem.SecureWipe(named) }
		defer cleanup()
		named = append(named, p...)
	})
}

// Nothing takes the result of these appends, so the variable keeps its length and
// only a wipe up to its capacity reaches the bytes.
func appendResultNotKept(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		short := make([]byte, 0, 64)
		defer func() { secmem.SecureWipe(short) }()
		use(append(short, p...)) // want "or add `defer secmem.SecureWipe\\(short\\[:cap\\(short\\)\\]\\)`"

		whole := make([]byte, 0, 64)
		defer secmem.SecureWipe(whole[:cap(whole)])
		use(append(whole, p...))

		long := make([]byte, 64)
		defer secmem.SecureWipe(long)
		use(append(long[:0], p...))
	})
}

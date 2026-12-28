package localcopy

import "github.com/deadpoets/secmem"

type ownKey []byte

func (k ownKey) Wipe()  { clear(k) }
func (k *ownKey) Zero() { clear((*k)[:cap(*k)]) }

type arrayKey [32]byte

func (k *arrayKey) Wipe()     { clear(k[:]) }
func (k arrayKey) WipedCopy() { clear(k[:]) }

func (k *arrayKey) ClearBit(n int) { k[n/8] &^= 1 << (n % 8) }

func wipe32(k *[32]byte)     { clear(k[:]) }
func bzero(b []byte)         { clear(b) }
func explicitBzero(b []byte) { clear(b) }
func cleanse(b []byte)       { clear(b) }

func wipedOtherWays(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		var a [32]byte
		defer wipe32(&a)
		copy(a[:], p)

		var b [32]byte
		bp := &b
		defer clear(bp[:])
		copy(b[:], p)

		var c [32]byte
		cp := &c
		defer wipe32(cp)
		copy(cp[:], p)

		d := ownKey(append([]byte(nil), p...))
		defer d.Wipe()

		var e arrayKey
		defer e.Wipe()
		copy(e[:], p)

		f := append([]byte(nil), p...)
		defer bzero(f)
		g := append([]byte(nil), p...)
		defer explicitBzero(g)
		h := append([]byte(nil), p...)
		defer cleanse(h)
		use(d, f, g, h)
	})
}

// notWiped: a pointer or a method alone is no wipe.
func notWiped(buf *secmem.SecureBuffer, send func(*[32]byte)) {
	_ = buf.WithBytes(func(p []byte) {
		var a [32]byte
		copy(a[:], p) // want "into a, .* or add `defer secmem.SecureWipe\\(a\\[:\\]\\)`"
		send(&a)

		n := new([32]byte)
		copy(n[:], p) // want "into n, .* or add `defer secmem.SecureWipe\\(n\\[:\\]\\)`"

		var c arrayKey
		defer c.WipedCopy() // the receiver is a copy
		copy(c[:], p)       // want `into c,`

		var d arrayKey
		copy(d[:], p) // want `into d,`
		d.ClearBit(3) // a method with an argument works on a part
	})
}

// loopOverSlices: a wipe in a loop over a list of slices is not seen.
func loopOverSlices(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		x := append([]byte(nil), p...) // want `into x,`
		y := append([]byte(nil), p...) // want `into y,`
		for _, s := range [][]byte{x, y} {
			secmem.SecureWipe(s)
		}
	})
}

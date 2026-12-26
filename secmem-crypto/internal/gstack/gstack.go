// Package gstack reports the bounds of the calling goroutine's stack, which
// the runtime does not export. secmemcrypto needs the size to keep the
// collector from moving a stack with key material on it.
//
// The bounds are read from the first two words of the runtime's g, where the
// linker, the assembler and runtime/cgo already require them to be. The
// caller must still treat them as untrusted: [Read] reports ok only if they
// describe a stack that contains the stack pointer.
package gstack

// minStack is the runtime's smallest goroutine stack.
const minStack = 2 << 10

// Read returns the size of the calling goroutine's stack and how much of it
// is in use at the call. ok is false if the bounds read are not those of a
// goroutine stack, and always where [Supported] is false. The runtime may move
// the goroutine to a stack of another size at any later call.
//
//go:noinline
func Read() (size, used uintptr, ok bool) {
	lo, hi, sp := bounds()
	return check(lo, hi, sp)
}

// check validates bounds: the stack pointer is inside them, and their size is
// a power of two, as every goroutine stack's is.
func check(lo, hi, sp uintptr) (size, used uintptr, ok bool) {
	if lo == 0 || sp <= lo || sp >= hi {
		return 0, 0, false
	}
	size = hi - lo
	if size < minStack || size&(size-1) != 0 {
		return 0, 0, false
	}
	return size, hi - sp, true
}

package gstack

import (
	"testing"
	"unsafe"
)

var sink byte

//go:noinline
func keep(b *[40 << 10]byte) { sink = b[0] }

// deeper reads the stack from under a 40 KiB frame.
//
//go:noinline
func deeper() (size, used uintptr, ok bool) {
	var b [40 << 10]byte
	keep(&b)
	size, used, ok = Read()
	keep(&b)
	return size, used, ok
}

func TestRead(t *testing.T) {
	if !Supported {
		if _, _, ok := Read(); ok {
			t.Fatal("bounds reported on an unsupported architecture")
		}
		t.Skip("not supported on this architecture")
	}
	done := make(chan struct{})
	go func() { // a goroutine of its own, whose stack has to grow
		defer close(done)
		_, used0, ok0 := Read()
		size, used, ok := deeper()
		if !ok0 || !ok {
			t.Errorf("Read refused a goroutine's own stack (%v, %v)", ok0, ok)
			return
		}
		if grew := used - used0; grew < 40<<10 || grew > 48<<10 {
			t.Errorf("a 40 KiB frame added %d bytes of use", grew)
		}
		if size < used {
			t.Errorf("%d bytes used of a %d byte stack", used, size)
		}
	}()
	<-done

	if asanBuild {
		return // -asan puts a local whose address is taken on the heap
	}
	var local byte
	lo, hi, _ := bounds()
	//nolint:gosec // G103: an address, compared and never dereferenced.
	if a := uintptr(unsafe.Pointer(&local)); a < lo || a >= hi {
		t.Errorf("a local at %#x is outside the stack's bounds %#x-%#x", a, lo, hi)
	}
	keepLocal(&local)
}

//go:noinline
func keepLocal(b *byte) { sink = *b }

func TestCheck_RefusesNonsense(t *testing.T) {
	for _, c := range []struct {
		name       string
		lo, hi, sp uintptr
	}{
		{"zero", 0, 0, 0},
		{"no low bound", 0, 1 << 20, 4096},
		{"sp below", 1 << 20, 1<<20 + 8192, 1<<20 - 8},
		{"sp above", 1 << 20, 1<<20 + 8192, 1<<20 + 8192},
		{"not a power of two", 1 << 20, 1<<20 + 8200, 1<<20 + 4096},
		{"too small", 1 << 20, 1<<20 + 1024, 1<<20 + 512},
	} {
		if _, _, ok := check(c.lo, c.hi, c.sp); ok {
			t.Errorf("%s: accepted", c.name)
		}
	}
	if size, used, ok := check(1<<20, 1<<20+8192, 1<<20+4096); !ok || size != 8192 || used != 4096 {
		t.Errorf("a valid stack: size %d, used %d, ok %v", size, used, ok)
	}
}

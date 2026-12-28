//go:build linux || darwin || windows

// Fault proofs for the page protections that Seal and ReadOnly promise. Each
// runs in a child process, as described in fault_probe_test.go. The other
// tests check the errors the methods return; only an access that goes round
// the methods, through a retained slice, shows what the page itself allows.

package secmem

import (
	"os"
	"strconv"
	"testing"
	"unsafe"
)

// announceAndWrite is announceAndRead for a write.
func announceAndWrite(addr uintptr) {
	os.Stdout.WriteString(faultProbeAddr + "0x" + strconv.FormatUint(uint64(addr), 16) + "\n")
	probeWrite(addr, 0xA5)
}

// probeStep ends the child when a set-up step fails: as a skip if the system
// refused to lock memory, otherwise as inconclusive, which fails the parent.
func probeStep(step string, err error) {
	switch {
	case err == nil:
		return
	case isLockRefused(err):
		os.Stdout.WriteString(faultProbeSkip + "\n")
		os.Exit(faultProbeExitSkip)
	}
	os.Stderr.WriteString("secmem: fault-probe step " + step + ": " + err.Error() + "\n")
	os.Exit(faultProbeExitUnknown)
}

// probeProtected makes a buffer, writes to it to show that it is accessible,
// runs protect on it, and returns the address of its first byte.
func probeProtected(protect func(*SecureBuffer), opts ...Option) (addr uintptr, ok bool) {
	buf, err := NewEmptyBuffer(64, opts...)
	if err != nil {
		return 0, false
	}
	probeKeep = append(probeKeep, buf)
	probeStep("WithBytes", buf.WithBytes(func(b []byte) {
		addr = uintptr(unsafe.Pointer(&b[0]))
		probeWrite(addr, 0x5A)
	}))
	protect(buf)
	return addr, true
}

var probeKeep []any //nolint:gochecknoglobals // keeps the probed objects alive

// A package variable, so that the cases are registered before the dispatcher
// in fault_probe_test.go runs from its init.
//
//nolint:gochecknoglobals // see above
var _ = func() bool {
	faultProbeCases["sealed_read"] = func() bool {
		addr, ok := probeProtected(func(b *SecureBuffer) { probeStep("Seal", b.Seal()) })
		if ok {
			announceAndRead(addr)
		}
		return !ok
	}
	faultProbeCases["readonly_write"] = func() bool {
		addr, ok := probeProtected(func(b *SecureBuffer) { probeStep("ReadOnly", b.ReadOnly()) })
		if ok {
			_ = probeRead(addr) // still readable
			announceAndWrite(addr)
		}
		return !ok
	}
	faultProbeCases["readonly_unsealed_write"] = func() bool {
		addr, ok := probeProtected(func(b *SecureBuffer) {
			probeStep("ReadOnly", b.ReadOnly())
			probeStep("Seal", b.Seal())
			probeStep("Unseal", b.Unseal())
		})
		if ok {
			_ = probeRead(addr)
			announceAndWrite(addr)
		}
		return !ok
	}
	faultProbeCases["readonly_closed_at_rest_write"] = func() bool {
		var buf *SecureBuffer
		addr, ok := probeProtected(func(b *SecureBuffer) {
			probeStep("ReadOnly", b.ReadOnly())
			buf = b
		}, WithClosedAtRest())
		if ok {
			probeStep("WithBytes", buf.WithBytes(func([]byte) {
				_ = probeRead(addr)
				announceAndWrite(addr)
			}))
		}
		return !ok
	}
	faultProbeCases["readonly_arena_write"] = func() bool {
		a, err := NewArena(32, 2)
		if err != nil {
			return true
		}
		probeKeep = append(probeKeep, a)
		slot, err := a.Acquire()
		probeStep("Acquire", err)
		var addr uintptr
		probeStep("WithBytes", slot.WithBytes(func(b []byte) {
			addr = uintptr(unsafe.Pointer(&b[0]))
			probeWrite(addr, 0x5A)
		}))
		probeStep("ReadOnly", a.ReadOnly())
		_ = probeRead(addr)
		announceAndWrite(addr)
		return false
	}
	faultProbeCases["seal_prekey_write"] = func() bool {
		if _, ok := probeProtected(func(b *SecureBuffer) { probeStep("Seal", b.Seal()) }); !ok {
			return true
		}
		addr := uintptr(unsafe.Pointer(&sealKeys.region.inner[0]))
		_ = probeRead(addr)
		announceAndWrite(addr)
		return false
	}
	return true
}()

// TestPageProtection_Faults: an access that a page protection forbids ends the
// process with a fault at that address.
func TestPageProtection_Faults(t *testing.T) {
	for _, name := range []string{
		"sealed_read",
		"readonly_write",
		"readonly_unsealed_write",
		"readonly_closed_at_rest_write",
		"readonly_arena_write",
		"seal_prekey_write",
	} {
		t.Run(name, func(t *testing.T) {
			if !probeFaulted(t, name) {
				t.Error("the access succeeded: the page protection is not in force")
			}
		})
	}
}

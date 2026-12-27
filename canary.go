// canary.go implements the overflow canary: the page-rounded slack between a
// buffer's usable bytes and its mapping boundary (and the inter-slot strips
// of a SecureArena) is filled with a random pattern that is verified before
// the memory is wiped. A WRITE that overruns the buffer but stays INSIDE the
// mapping — too short to reach the guard page — corrupts the pattern and is
// reported as ErrCanaryViolation when the region is destroyed, the slot
// released, or everything wiped by WipeAllSecrets. It is not noticed earlier,
// and an out-of-bounds read is never noticed.
//
// HONESTY: the canary is a memory-safety bug-catcher, NOT a confidentiality
// control. It detects accidental overwrites by the process itself; it does
// nothing against an attacker who can read process memory (that is
// memfd_secret's job), and an in-process attacker who can read the pattern
// can forge it. The pattern is process-global, generated once from
// crypto/rand.

package secmem

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"sync"
)

// canaryLen is the length of the repeating canary pattern. An overwrite goes
// unnoticed only if it writes the bytes already there: for random data that is
// 1 in 256 for a single byte and 2^-128 for a whole 16-byte strip. 16 keeps
// arena inter-slot strips cheap.
const canaryLen = 16

var (
	canaryOnce    sync.Once
	canaryPattern [canaryLen]byte
	canaryInitErr error
)

// canaryInit generates the process-global pattern on first use. A crypto/rand
// failure is returned (and allocation fails closed) rather than falling back
// to a predictable pattern: a canary that can be guessed by accident is a
// canary that lies.
func canaryInit() error {
	canaryOnce.Do(func() {
		if _, err := rand.Read(canaryPattern[:]); err != nil {
			canaryInitErr = fmt.Errorf("secmem: canary init: %w", err)
		}
	})
	return canaryInitErr
}

// fillCanary writes the repeating pattern over b (the slack or strip to arm).
// An empty b is a no-op.
func fillCanary(b []byte) error {
	if err := canaryInit(); err != nil {
		return err
	}
	for i := range b {
		b[i] = canaryPattern[i%canaryLen]
	}
	return nil
}

// canaryLayout enumerates the [start,end) ranges of a region's inner bytes that
// fillCanary armed — WITHOUT materializing them.
//
// It is a descriptor rather than a [][2]int because an arena arms one strip per
// slot: a materialized list would cost 16 bytes of Go heap per slot, and the
// layout is regular enough to regenerate in O(1) space.
//
// A SecureBuffer has exactly one zone (the page slack past its usable bytes)
// and uses tail alone.
//
// Pointer-free by construction: no slice header, nothing for the GC to trace,
// and nothing that has to stay alive on the janitor's behalf after the owning
// wrapper is gone.
type canaryLayout struct {
	// stride, slotSize and count describe an arena's inter-slot strips: zone i
	// is [i*stride+slotSize, (i+1)*stride) for 0 <= i < count. All zero for a
	// buffer, which has no strips.
	stride, slotSize, count int

	// tail is the single trailing zone — a buffer's page slack, or an arena's
	// page-rounding remainder past the last strip. Empty when tail[1] <= tail[0],
	// which is the exact-fit case and is normal, not an error.
	tail [2]int
}

// bufferCanary describes a buffer's single slack zone: everything between its
// usable bytes and the end of the mapping. Empty when the allocation happens to
// land exactly on the boundary.
func bufferCanary(usable, innerLen int) canaryLayout {
	if usable >= innerLen {
		return canaryLayout{}
	}
	return canaryLayout{tail: [2]int{usable, innerLen}}
}

// arenaCanary describes an arena's per-slot strips plus its page-rounding tail.
func arenaCanary(stride, slotSize, count, innerLen int) canaryLayout {
	l := canaryLayout{stride: stride, slotSize: slotSize, count: count}
	if used := count * stride; used < innerLen {
		l.tail = [2]int{used, innerLen}
	}
	return l
}

// forEachZone calls fn with every armed [lo,hi) range, in ascending order,
// stopping early if fn returns false.
func (c canaryLayout) forEachZone(fn func(lo, hi int) bool) {
	for i := 0; i < c.count; i++ {
		lo, hi := i*c.stride+c.slotSize, (i+1)*c.stride
		if lo >= hi {
			continue
		}
		if !fn(lo, hi) {
			return
		}
	}
	if c.tail[0] < c.tail[1] {
		fn(c.tail[0], c.tail[1])
	}
}

// arm fills every zone of the layout with the canary pattern.
//
// Arming and verifying are driven by the SAME descriptor, which is the point of
// having one: a strip that is armed but not checked (or checked but never
// armed) is a canary that lies, and keeping the two loops in separate files is
// how that happens.
func (c canaryLayout) arm(inner []byte) error {
	var err error
	c.forEachZone(func(lo, hi int) bool {
		if !inBounds(lo, hi, len(inner)) {
			return true
		}
		if e := fillCanary(inner[lo:hi]); e != nil {
			err = e
			return false
		}
		return true
	})
	return err
}

// intact reports whether every zone still holds the pattern arm wrote. It stops
// at the first violated zone: the caller gets a single boolean either way, and
// the comparison within a zone is constant-time (see canaryIntact).
func (c canaryLayout) intact(inner []byte) bool {
	ok := true
	c.forEachZone(func(lo, hi int) bool {
		if !inBounds(lo, hi, len(inner)) {
			return true
		}
		if !canaryIntact(inner[lo:hi]) {
			ok = false
			return false
		}
		return true
	})
	return ok
}

// inBounds guards the slice expressions above. By construction every generated
// zone lies inside the mapping — allocSecretMem rounds the region UP past
// count*stride — so this never fires. It is here anyway because these two
// methods run on the emergency-wipe path, which executes during process
// termination and possibly from a signal handler: a bounds panic there would
// abandon every secret the pass had not reached yet. Skipping a malformed zone
// degrades one check; panicking loses the wipe.
func inBounds(lo, hi, length int) bool {
	return lo >= 0 && lo < hi && hi <= length
}

// canaryIntact reports whether b still holds the exact pattern fillCanary
// wrote. The comparison is constant-time in len(b) — it does not short-circuit
// at the first mismatch, so the check's timing reveals nothing about where a
// corruption sits. An empty b is vacuously intact. If the canary was never
// initialized (allocation would have failed), b cannot have been filled and
// the answer is false.
func canaryIntact(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	if canaryInit() != nil {
		return false
	}
	acc := byte(0)
	for i := range b {
		acc |= b[i] ^ canaryPattern[i%canaryLen]
	}
	return subtle.ConstantTimeByteEq(acc, 0) == 1
}

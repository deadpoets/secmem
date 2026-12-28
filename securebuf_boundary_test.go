package secmem

import (
	"errors"
	"io"
	"testing"
	"unsafe"
)

// ─── Truncate boundary tests ──────────────────────────────────────────────────

// TestTruncate_ToZero verifies that Truncate(0) succeeds and sets Len() to 0.
// This pins the n >= 0 lower-boundary: a CONDITIONALS_BOUNDARY mutation on
// n < 0 (→ n <= 0) would reject n=0 as invalid.
func TestTruncate_ToZero(t *testing.T) {
	t.Parallel()
	const size = 32
	buf, err := NewEmptyBuffer(size)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	if err := buf.Truncate(0); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Truncate(0): %v", err)
	}
	if buf.Len() != 0 {
		t.Errorf("Len() after Truncate(0) = %d, want 0", buf.Len())
	}
}

// TestTruncate_ToExactLen verifies that Truncate(len) is a valid no-op (tail is
// empty; no bytes are wiped, length unchanged). This pins the n <= len(data)
// upper-boundary: a CONDITIONALS_BOUNDARY mutation on n > len(data) (→ n >=)
// would reject this valid call.
func TestTruncate_ToExactLen(t *testing.T) {
	t.Parallel()
	const size = 32
	buf, err := NewEmptyBuffer(size)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	if err := buf.Truncate(size); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Truncate(%d): %v", size, err)
	}
	if buf.Len() != size {
		t.Errorf("Len() after Truncate(%d) = %d, want %d", size, buf.Len(), size)
	}
}

// TestTruncate_Negative verifies that Truncate(-1) returns an error. Pins the
// lower boundary from below: a mutation that removes the n < 0 guard would
// allow this to proceed to a runtime slice panic.
func TestTruncate_Negative(t *testing.T) {
	t.Parallel()
	buf, err := NewEmptyBuffer(32)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	if err := buf.Truncate(-1); err == nil {
		t.Fatal("Truncate(-1): expected error, got nil")
	}
}

// TestTruncate_PastEnd verifies that Truncate(len+1) returns an error. Pins the
// upper boundary from above: a mutation that removes the n > len(data) guard
// would allow this to proceed to a slice-out-of-bounds panic.
func TestTruncate_PastEnd(t *testing.T) {
	t.Parallel()
	const size = 32
	buf, err := NewEmptyBuffer(size)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	if err := buf.Truncate(size + 1); err == nil {
		t.Fatalf("Truncate(%d): expected error, got nil", size+1)
	}
}

// TestTruncate_EmptyTail_NoWipeNeeded verifies that Truncate(len), whose tail is
// empty, returns nil and leaves the length alone.
func TestTruncate_EmptyTail_NoWipeNeeded(t *testing.T) {
	t.Parallel()
	const size = 16
	buf, err := NewEmptyBuffer(size)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	if err := buf.Truncate(size); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Truncate(%d) with empty tail: %v", size, err)
	}
	if buf.Len() != size {
		t.Errorf("Len() = %d, want %d", buf.Len(), size)
	}
}

// TestTruncate_NonEmptyTail_Wiped verifies that after Truncate(n) where n < len,
// the tail is zeroed in the mapping, where no access method can reach it
// any more, and the kept head is unchanged.
func TestTruncate_NonEmptyTail_Wiped(t *testing.T) {
	t.Parallel()
	buf, err := NewBuffer([]byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")) // 32 'A's
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	// Truncate to 16 — the tail [16:32] must be zeroed.
	if err := buf.Truncate(16); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Truncate(16): %v", err)
	}

	// Read the first 16 bytes — should still be 'A'.
	head := make([]byte, 16)
	if n, err := buf.CopyOut(head, 0); err != nil || n != 16 {
		skipIfLockRefused(t, err)
		t.Fatalf("Read head: n=%d, err=%v", n, err)
	}
	for i, b := range head {
		if b != 'A' {
			t.Errorf("head[%d] = %#x, want 'A'", i, b)
		}
	}

	// Look at the mapping itself: the buffer's own slices end at 16 now.
	if err := buf.WithBytes(func(b []byte) {
		if i := firstNonZero(unsafe.Slice(&b[0], 32)[16:]); i >= 0 {
			t.Errorf("byte %d of the truncated tail is still in memory", i)
		}
	}); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("WithBytes: %v", err)
	}

	// Reading from offset 16 should fail (out of range after truncation).
	if n, err := buf.CopyOut(make([]byte, 1), 16); err == nil {
		t.Errorf("Read past truncation returned n=%d, want error", n)
	}
}

// ─── NewEmptyBuffer size-0 boundary ──────────────────────────────────────────

// TestNewEmptyBuffer_SizeZero verifies that size=0 returns an error.
// A CONDITIONALS_BOUNDARY mutation on size <= 0 (→ size < 0) would allow
// size=0 through and attempt to allocate zero bytes of mlock'd memory.
func TestNewEmptyBuffer_SizeZero(t *testing.T) {
	t.Parallel()
	if _, err := NewEmptyBuffer(0); err == nil {
		t.Fatal("NewEmptyBuffer(0): expected error, got nil")
	}
}

// TestNewEmptyBuffer_SizeOne verifies that size=1, the valid lower boundary,
// succeeds.
func TestNewEmptyBuffer_SizeOne(t *testing.T) {
	t.Parallel()
	buf, err := NewEmptyBuffer(1)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer(1): %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	if buf.Len() != 1 {
		t.Errorf("Len() = %d, want 1", buf.Len())
	}
}

// ─── ByteAt / SetByteAt exact-boundary ───────────────────────────────────────

// TestByteAt_ExactLastIndex verifies that ByteAt(len-1) (the last valid index)
// succeeds. A CONDITIONALS_BOUNDARY mutation on i >= len(data) (→ i > len(data))
// would incorrectly allow i=len, so we also need to confirm that i=len fails.
func TestByteAt_ExactLastIndex(t *testing.T) {
	t.Parallel()
	const size = 8
	buf, err := NewEmptyBuffer(size)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	// Last valid index must succeed.
	if _, err := buf.ByteAt(size - 1); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("ByteAt(%d): %v", size-1, err)
	}
	// Exact-len must fail.
	if _, err := buf.ByteAt(size); err == nil {
		t.Errorf("ByteAt(%d): expected error for exact-len index, got nil", size)
	}
}

// TestSetByteAt_ExactLastIndex mirrors TestByteAt_ExactLastIndex for writes.
func TestSetByteAt_ExactLastIndex(t *testing.T) {
	t.Parallel()
	const size = 8
	buf, err := NewEmptyBuffer(size)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	if err := buf.SetByteAt(size-1, 0xFF); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("SetByteAt(%d, 0xFF): %v", size-1, err)
	}
	if err := buf.SetByteAt(size, 0xFF); err == nil {
		t.Errorf("SetByteAt(%d): expected error for exact-len index, got nil", size)
	}
}

// TestCopyOut_ExactLastValidOffset verifies that CopyOut at offset=len-1 returns
// the 1 byte available there, and at offset=len returns an error.
func TestCopyOut_ExactLastValidOffset(t *testing.T) {
	t.Parallel()
	const size = 8
	buf, err := NewBuffer([]byte("ABCDEFGH"))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	dst := make([]byte, 4)

	// offset = size-1: reads 1 byte from position 7.
	n, err := buf.CopyOut(dst, size-1)
	if err != nil || n != 1 {
		skipIfLockRefused(t, err)
		t.Errorf("Read(offset=%d): got n=%d, err=%v; want n=1, nil", size-1, n, err)
	}

	// offset = size: must return an error.
	if n, err := buf.CopyOut(dst, size); err == nil {
		t.Errorf("Read(offset=%d): got n=%d nil, want error", size, n)
	}
}

// TestCopyIn_ExactLastValidOffset verifies CopyIn at offset=len-1 and offset=len.
func TestCopyIn_ExactLastValidOffset(t *testing.T) {
	t.Parallel()
	const size = 8
	buf, err := NewEmptyBuffer(size)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	src := []byte{0xFF, 0xFF}

	// offset = size-1: one byte fits, and the second is not dropped in silence.
	if n, err := buf.CopyIn(src, size-1); n != 0 || !errors.Is(err, io.ErrShortBuffer) {
		skipIfLockRefused(t, err)
		t.Errorf("Write(2 bytes, offset=%d): got n=%d, err=%v; want 0, io.ErrShortBuffer", size-1, n, err)
	}
	n, err := buf.CopyIn(src[:1], size-1)
	if err != nil || n != 1 {
		skipIfLockRefused(t, err)
		t.Errorf("Write(offset=%d): got n=%d, err=%v; want n=1, nil", size-1, n, err)
	}

	// offset = size: must return an error.
	if n, err := buf.CopyIn(src, size); err == nil {
		t.Errorf("Write(offset=%d): got n=%d nil, want error", size, n)
	}
}

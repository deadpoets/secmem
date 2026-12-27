// securebuf_access.go implements the controlled access API for SecureBuffer.
//
// The borrowing accessors hold the lock for the whole operation, so Destroy
// (which takes the write lock) cannot race an in-flight access. The copy-out
// methods (ExposeString, WriteTo, ReadFrom) are the deliberate exception: they
// snapshot the contents under the lock and release it before returning or
// streaming the copy, so a slow reader/writer cannot block Destroy, including
// the emergency-wipe path.
//
// Locking protocol:
//
//	rLock — held by the read accessors for the full operation; concurrent
//	        reads are safe.
//	lock  — held by Destroy and the mutating methods; blocks until rLocks drain.
//
// This eliminates the classic TOCTOU race of lock → copy pointer → unlock →
// use pointer: between the unlock and the use, Destroy could Munmap the
// region, causing a SIGSEGV.

package secmem

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

// WithBytes calls fn with the underlying byte slice. The slice is valid ONLY
// for the duration of fn — it MUST NOT be stored or referenced after fn returns.
//
// The RLock is held for the entire callback, so Destroy blocks until fn returns.
// This is the preferred access pattern; use WithBytesErr when fn returns an error.
//
// NOT REENTRANT: fn MUST NOT call any method on the SAME buffer that takes its
// lock: the access methods (WithBytes, WithBytesErr, CopyOut, ConstantTimeEqual,
// …) and equally the queries Len, MappedLen, IsSealed and IsDestroyed. The
// lock is writer-preferring, so if another goroutine calls
// Destroy/CopyIn/Seal/ReadOnly, or [WipeAllSecrets] runs, while fn holds the
// read lock, a nested same-buffer read lock would block on the waiting writer
// while that writer blocks on fn's outstanding read lock — a deadlock.
//
// Nesting access to a DIFFERENT buffer (e.g. the decrypt-into pattern:
// key.WithBytesErr → out.WithBytesErr) is safe only if every goroutine that
// nests the same two buffers does so in the same order; two goroutines
// nesting them in opposite orders can deadlock once a writer is queued on
// either. Nest in ascending [SecureBuffer.LockOrder].
//
// READ-ONLY BUFFERS: while the buffer is read-only ([SecureBuffer.ReadOnly])
// the slice is backed by a PROT_READ page. A write through it is not
// intercepted — no supported OS has sub-page protection and this method
// cannot know what fn does — and faults the process. Treat the slice as
// read-only for as long as the buffer is; the mutating methods return
// [ErrReadOnly] instead.
//
// When it returns, the vector and general-purpose registers are cleared (on
// amd64 and arm64), as they are after CopyIn, CopyOut, ByteAt, SetByteAt,
// ConstantTimeEqual, WriteTo, ReadFrom and the copying constructors. A copy of the secret moves
// through registers, and left there it would be saved onto a goroutine stack by
// the next asynchronous preemption on the thread — measured by secmem-crypto's
// residue test. That covers what fn leaves behind; a preemption landing while
// fn is still running is only prevented inside a [Scrub] window.
//
// Returns [ErrDestroyed] if the buffer has been destroyed, [ErrWiped] (which
// wraps it) if [WipeAllSecrets] emptied it, and [ErrSealed] if it is sealed;
// fn is not called in any of these cases.
func (s *SecureBuffer) WithBytes(fn func([]byte)) error {
	if fn == nil {
		return errors.New("secmem.SecureBuffer.WithBytes: nil fn")
	}
	if s == nil || s.bufferState == nil {
		return ErrDestroyed
	}
	defer clearRegisters() // registered first, so it runs last, after the unlock
	s.mu.rLock()
	defer s.mu.rUnlock()
	if s.data == nil {
		return ErrDestroyed
	}
	if s.wiped.Load() {
		return ErrWiped
	}
	if s.sealed {
		return ErrSealed
	}
	if s.closedAtRest {
		return s.borrowClosed(fn, nil)
	}
	fn(s.data)
	return nil
}

// WithBytesErr is like WithBytes but fn may return an error, which is propagated.
// Returns [ErrDestroyed] if the buffer has been destroyed, [ErrWiped] if
// [WipeAllSecrets] emptied it, and [ErrSealed] if it is sealed; fn is not
// called in any of these cases.
//
// NOT REENTRANT: as with [SecureBuffer.WithBytes], fn must not call another
// access method on the same buffer (deadlock risk under a concurrent writer);
// nesting onto a different buffer is safe only in a consistent order, as
// there (ascending [SecureBuffer.LockOrder]). As there too, a write through the
// slice while the buffer is read-only faults rather than returning
// [ErrReadOnly].
func (s *SecureBuffer) WithBytesErr(fn func([]byte) error) error {
	if fn == nil {
		return errors.New("secmem.SecureBuffer.WithBytesErr: nil fn")
	}
	if s == nil || s.bufferState == nil {
		return ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.rLock()
	defer s.mu.rUnlock()
	if s.data == nil {
		return ErrDestroyed
	}
	if s.wiped.Load() {
		return ErrWiped
	}
	if s.sealed {
		return ErrSealed
	}
	if s.closedAtRest {
		return s.borrowClosed(nil, fn)
	}
	return fn(s.data)
}

// ExposeString returns the buffer contents as a Go string, for third-party
// APIs that accept only strings. It is the weakest accessor in the package;
// prefer [SecureBuffer.WithBytes] or [SecureBuffer.WithBytesErr] whenever the
// consumer can take a []byte.
//
// Because Go strings are immutable, the returned string is a copy of the secret
// that secmem can neither lock, exclude from core dumps, nor wipe. A fresh copy
// is made on every call. It is unaffected by Destroy and lives until the
// garbage collector reclaims it — and the GC does not zero reclaimed memory, so
// the bytes may linger until that memory is reused.
//
// Keeping the returned string is safe — connection pools, loggers, and caches
// routinely do — but it extends the secret's lifetime beyond secmem's control.
// Do not use ExposeString for material whose exposure must end at Destroy.
//
// The copy is taken under the read lock. On linux/amd64 and linux/arm64
// GOEXPERIMENT=runtimesecret builds it is a garbage-collector-tracked allocation, erased once nothing references
// it — best-effort timing, never a guarantee; a string you keep is never
// erased.
//
// Returns [ErrDestroyed] if the buffer has been destroyed, [ErrWiped] if
// [WipeAllSecrets] emptied it, and [ErrSealed] if it is sealed.
func (s *SecureBuffer) ExposeString() (string, error) {
	var str string
	if err := s.WithBytesErr(func(b []byte) error {
		// Snapshot the secret as a string under the read lock. Do NOT try to
		// wipe str afterwards: for len(b)==1 the runtime returns a string
		// aliasing its global staticuint64s table (no copy is made), and
		// mutating a string a caller may have retained violates Go's
		// immutability contract and races readers invisibly to the race
		// detector. On runtimesecret builds Scrub makes the copy a
		// GC-tracked allocation that is erased once nothing references it.
		Scrub(func() { str = string(b) }) //nolint:secmem-lint
		return nil
	}); err != nil {
		return "", err
	}
	return str, nil
}

// CopyOut copies bytes from the buffer into dst, starting at srcOffset.
// Returns the number of bytes copied (min of len(dst) and available bytes).
//
// It is a random-access copy, not an [io.Reader]; the streaming counterpart is
// [SecureBuffer.WriteTo]. The RLock is held for the entire copy. If dst is
// itself an off-heap region, no heap copy occurs. If dst is heap-allocated,
// the caller is responsible for wiping it.
func (s *SecureBuffer) CopyOut(dst []byte, srcOffset int) (int, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.rLock()
	defer s.mu.rUnlock()
	if s.data == nil {
		return 0, ErrDestroyed
	}
	if s.wiped.Load() {
		return 0, ErrWiped
	}
	if s.sealed {
		return 0, ErrSealed
	}
	if srcOffset < 0 || srcOffset >= len(s.data) {
		return 0, fmt.Errorf("secmem.SecureBuffer.CopyOut: srcOffset %d out of range [0, %d)", srcOffset, len(s.data))
	}
	if s.closedAtRest {
		return s.copyClosed(dst, s.data[srcOffset:])
	}
	return copy(dst, s.data[srcOffset:]), nil
}

// CopyIn copies bytes from src into the buffer, starting at dstOffset.
// Returns the number of bytes written (min of len(src) and available space).
//
// It is a random-access copy, not an [io.Writer]; the streaming counterpart is
// [SecureBuffer.ReadFrom]. The exclusive lock is held for the copy,
// serializing all concurrent writes and preventing races with
// ReadOnly/ReadWrite page-protection changes.
func (s *SecureBuffer) CopyIn(src []byte, dstOffset int) (int, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.lock()
	defer s.mu.unlock()
	if s.data == nil {
		return 0, ErrDestroyed
	}
	if s.wiped.Load() {
		return 0, ErrWiped
	}
	if s.sealed {
		return 0, ErrSealed
	}
	if s.readOnly {
		return 0, ErrReadOnly
	}
	if dstOffset < 0 || dstOffset >= len(s.data) {
		return 0, fmt.Errorf("secmem.SecureBuffer.CopyIn: dstOffset %d out of range [0, %d)", dstOffset, len(s.data))
	}
	return s.store(s.data[dstOffset:], src)
}

// ByteAt returns the byte at index i.
// Returns an error if i is out of range or the buffer has been destroyed.
//
// Design note: a conventional implementation panics on a bad index; secmem
// returns an error instead, honoring the library's "no panics in library
// code" policy.
func (s *SecureBuffer) ByteAt(i int) (byte, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // one secret byte still moves through a register; see WithBytes
	s.mu.rLock()
	defer s.mu.rUnlock()
	if s.data == nil {
		return 0, ErrDestroyed
	}
	if s.wiped.Load() {
		return 0, ErrWiped
	}
	if s.sealed {
		return 0, ErrSealed
	}
	if i < 0 || i >= len(s.data) {
		return 0, fmt.Errorf("secmem.SecureBuffer.ByteAt: index %d out of range [0, %d)", i, len(s.data))
	}
	if s.closedAtRest {
		var one [1]byte
		_, err := s.copyClosed(one[:], s.data[i:i+1])
		return one[0], err
	}
	return s.data[i], nil
}

// SetByteAt sets the byte at index i to v.
// Returns an error if i is out of range or the buffer has been destroyed.
//
// The exclusive lock is held to prevent races with ReadOnly/ReadWrite and
// with concurrent CopyIn, SetByteAt, ReadFrom and Truncate calls.
func (s *SecureBuffer) SetByteAt(i int, v byte) error {
	if s == nil || s.bufferState == nil {
		return ErrDestroyed
	}
	defer clearRegisters() // see ByteAt
	s.mu.lock()
	defer s.mu.unlock()
	if s.data == nil {
		return ErrDestroyed
	}
	if s.wiped.Load() {
		return ErrWiped
	}
	if s.sealed {
		return ErrSealed
	}
	if s.readOnly {
		return ErrReadOnly
	}
	if i < 0 || i >= len(s.data) {
		return fmt.Errorf("secmem.SecureBuffer.SetByteAt: index %d out of range [0, %d)", i, len(s.data))
	}
	one := [1]byte{v}
	_, err := s.store(s.data[i:i+1], one[:])
	return err
}

// ConstantTimeEqual performs a constant-time comparison of the buffer contents
// against other. Returns (false, nil) when lengths differ.
// Returns (false, ErrDestroyed) if the buffer has been destroyed.
func (s *SecureBuffer) ConstantTimeEqual(other []byte) (bool, error) {
	if s == nil || s.bufferState == nil {
		return false, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.rLock()
	defer s.mu.rUnlock()
	if s.data == nil {
		return false, ErrDestroyed
	}
	if s.wiped.Load() {
		return false, ErrWiped
	}
	if s.sealed {
		return false, ErrSealed
	}
	if len(s.data) != len(other) {
		return false, nil
	}
	if s.closedAtRest {
		return s.equalClosed(other)
	}
	return subtle.ConstantTimeCompare(s.data, other) == 1, nil
}

// WriteTo implements io.WriterTo. Copies the buffer contents into a temporary
// heap slice under the read lock, releases the lock, then writes the copy to w.
//
// This decouples Destroy from any I/O latency: a stalled network peer or slow
// pipe no longer prevents Destroy (including the emergency-wipe path) from
// proceeding. The temporary copy is wiped after the write, on every outcome.
//
// NOTE: For network or pipe targets, wrap w with a write deadline before
// calling WriteTo to bound the lifetime of the in-flight copy.
func (s *SecureBuffer) WriteTo(w io.Writer) (int64, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.rLock()
	if s.data == nil {
		s.mu.rUnlock()
		return 0, ErrDestroyed
	}
	if s.wiped.Load() {
		s.mu.rUnlock()
		return 0, ErrWiped
	}
	if s.sealed {
		s.mu.rUnlock()
		return 0, ErrSealed
	}
	if err := s.open(); err != nil {
		s.mu.rUnlock()
		return 0, err
	}
	// Copy under rLock so the snapshot is consistent; release before blocking I/O.
	tmp := make([]byte, len(s.data))
	copy(tmp, s.data)
	cerr := s.close()
	s.mu.rUnlock()
	if cerr != nil {
		secureWipeSlice(tmp)
		return 0, cerr
	}

	// Deferred so the heap copy is wiped on every outcome — including a
	// panicking io.Writer, which would otherwise unwind past an inline wipe.
	defer secureWipeSlice(tmp)
	n, err := w.Write(tmp)
	return int64(n), err
}

// ReadFrom implements [io.ReaderFrom], except that it stops when the buffer is
// full: it reads from r until it has Len bytes or r is at EOF, and overwrites
// the buffer from its start. It returns the number of bytes stored. If r ended
// with fewer than Len bytes the rest of the buffer keeps its old contents and
// the error is nil, so check the count.
//
// Only a plain [io.EOF] is the end of r. Any other error is returned, and then
// nothing is stored: the buffer still holds exactly what it held before the
// call, and the count is how many bytes were taken from r. That includes
// [io.ErrUnexpectedEOF], which net/http returns for a response body that was
// cut off, and an error r returns together with its last bytes. A reader that
// keeps returning no data and no error fails with [io.ErrNoProgress]. Returns
// [ErrDestroyed], [ErrWiped], [ErrSealed] or [ErrReadOnly] in those states.
//
// The data passes through a temporary slice on the Go heap, so that no lock is
// held while r is read and a stalled peer cannot block Destroy or
// [WipeAllSecrets]. That slice is unlocked ordinary memory; it is wiped before
// ReadFrom returns, on every outcome.
func (s *SecureBuffer) ReadFrom(r io.Reader) (int64, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	// Determine buffer size under rLock (brief, non-blocking).
	s.mu.rLock()
	if s.data == nil {
		s.mu.rUnlock()
		return 0, ErrDestroyed
	}
	if s.wiped.Load() {
		s.mu.rUnlock()
		return 0, ErrWiped
	}
	if s.sealed {
		s.mu.rUnlock()
		return 0, ErrSealed
	}
	if s.readOnly {
		// Fail fast before reading from r: the copy below would fault on the
		// PROT_READ page. Re-checked under the exclusive lock (a concurrent
		// ReadOnly could land between here and the write).
		s.mu.rUnlock()
		return 0, ErrReadOnly
	}
	size := len(s.data)
	s.mu.rUnlock()

	// Read into a temporary heap buffer without holding any lock. Deferred wipe
	// so the copy is erased on every outcome — including a panicking io.Reader.
	tmp := make([]byte, size)
	defer secureWipeSlice(tmp)
	n, err := readSource(r, tmp)
	if err != nil {
		return int64(n), err
	}

	// Copy into secure memory under the exclusive lock.
	s.mu.lock()
	if s.data == nil {
		s.mu.unlock()
		return 0, ErrDestroyed
	}
	if s.wiped.Load() {
		s.mu.unlock()
		return 0, ErrWiped
	}
	if s.sealed {
		s.mu.unlock()
		return 0, ErrSealed
	}
	if s.readOnly {
		// Authoritative check: refuse rather than fault on the PROT_READ page.
		s.mu.unlock()
		return 0, ErrReadOnly
	}
	// The count returned is what was stored: a Truncate between the size
	// snapshot above and this copy leaves room for fewer bytes than were read.
	if err := s.open(); err != nil {
		s.mu.unlock()
		return 0, err
	}
	n = copy(s.data, tmp[:n])
	cerr := s.close()
	s.mu.unlock()
	return int64(n), cerr
}

// maxEmptyReads is how many times in a row readSource accepts no data and no
// error before it gives up. The same bound bufio uses.
const maxEmptyReads = 100

// readSource reads from r until dst is full or r is at EOF, and returns the
// number of bytes read. EOF is not an error, with or without data before it.
//
// This is not io.ReadFull because io.ReadFull reports a source that ended early
// as io.ErrUnexpectedEOF, the same value a source returns when it was itself cut
// off. A secret shortened by a dropped connection would then look complete.
// It also drops an error that arrives with the last bytes; here that error is
// returned, since it may be the reader saying those bytes are bad.
func readSource(r io.Reader, dst []byte) (n int, err error) {
	empty := 0
	for n < len(dst) {
		got, err := r.Read(dst[n:])
		if got < 0 || got > len(dst)-n {
			return n, fmt.Errorf("secmem: reader returned an invalid count %d for a read of %d bytes", got, len(dst)-n)
		}
		n += got
		// Compared, not errors.Is: io.Reader's end of input is io.EOF itself, and
		// an error that wraps it is the source reporting something else.
		if err == io.EOF { //nolint:errorlint // see above
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if got > 0 {
			empty = 0
		} else if empty++; empty >= maxEmptyReads {
			return n, io.ErrNoProgress
		}
	}
	return n, nil
}

// NewBufferFromReader allocates a SecureBuffer of up to size bytes and fills
// it from r. The buffer's [SecureBuffer.Len] is the number of bytes read: a
// source shorter than size gives a shorter buffer, never a zero-padded one,
// so where a secret must have an exact length, check Len. A source longer
// than size is read only up to size; the rest stays in r.
//
// A source that yields nothing at all is refused with [io.EOF] and no buffer:
// an empty key file is far more often a mistake than a secret, and unlike
// [SecureBuffer.ReadFrom], which follows [io.ReaderFrom] and reports (0, nil),
// a constructor can say so. Any other read error is returned with no buffer,
// [io.ErrUnexpectedEOF] from a source that was cut off included. The data passes
// through the Go heap on the way, as described at ReadFrom.
func NewBufferFromReader(r io.Reader, size int, opts ...Option) (*SecureBuffer, error) {
	buf, err := NewEmptyBuffer(size, opts...)
	if err != nil {
		return nil, err
	}
	// Also on a panic in r: nothing else would release the buffer until the
	// garbage collector found it.
	keep := false
	defer func() {
		if !keep {
			_ = buf.Destroy()
		}
	}()
	n, err := buf.ReadFrom(r)
	if err == nil && n == 0 {
		err = io.EOF
	}
	if err == nil && int(n) < size {
		err = buf.Truncate(int(n))
	}
	if err != nil {
		return nil, err
	}
	keep = true
	return buf, nil
}

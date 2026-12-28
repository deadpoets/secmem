// securebuf_access.go implements the controlled access API for SecureBuffer.
//
// Every access holds the lock while it touches the region, so Destroy (which
// takes the write lock) cannot race it. WriteTo and ReadFrom hold it only for
// the copy between the region and a temporary heap slice, not while they talk
// to the writer or reader, so a slow peer cannot block Destroy or an emergency
// wipe.
//
// Locking protocol:
//
//	rLock — held by the read accessors; concurrent reads are safe.
//	lock  — held by Destroy and the mutating methods; blocks until rLocks drain.
//
// Never unlock between taking the data pointer and using it: Destroy could
// unmap the region in between.

package secmem

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"runtime"
)

// WithBytes calls fn with the underlying byte slice. The slice is valid ONLY
// for the duration of fn — it MUST NOT be stored or referenced after fn returns.
//
// The buffer's shared lock is held for the entire callback, so Destroy blocks
// until fn returns. This is the preferred access pattern; use WithBytesErr when
// fn returns an error.
//
// NOT REENTRANT: fn MUST NOT call any method on the SAME buffer that takes its
// lock. Methods that change the buffer (Destroy, CopyIn, SetByteAt, Truncate,
// ReadFrom, Seal, Unseal, ReadOnly, ReadWrite), and [WipeAllSecrets], wait for
// fn to return and so deadlock at once. The read accessors and the queries
// (WithBytes, CopyOut, ConstantTimeEqual, Len, MappedLen, IsSealed,
// IsDestroyed, …) deadlock whenever another goroutine is waiting to change the
// buffer: the lock prefers writers, so the nested read waits for that writer
// while the writer waits for fn.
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
// amd64, arm64 and 386), as they are after CopyIn, CopyOut, ByteAt, SetByteAt,
// ConstantTimeEqual, WriteTo, ReadFrom and the copying constructors. A copy of
// the secret moves through registers, and left there it could be saved to
// ordinary memory by the next asynchronous preemption on the thread — measured
// by secmem-crypto's residue test. That covers what fn leaves in registers, not
// what it leaves on its stack, and a preemption landing while fn is still
// running is only prevented inside a [Scrub] window on Linux.
//
// Returns [ErrDestroyed] if the buffer has been destroyed, [ErrWiped] (which
// wraps it) if [WipeAllSecrets] emptied it, and [ErrSealed] if it is sealed;
// fn is not called in any of these cases. A buffer built with
// [WithClosedAtRest] can also fail to open, in which case fn is not called, or
// to close again, in which case fn has already run.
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
	if s.data() == nil {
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
	fn(s.data())
	// The rest needs only the lock. Without this the collector could find an
	// otherwise forgotten buffer unreachable while fn runs, and its cleanup
	// would wait for this borrow on one of the runtime's few cleanup goroutines.
	runtime.KeepAlive(s.bufferState)
	return nil
}

// WithBytesErr is like [SecureBuffer.WithBytes] but fn may return an error,
// which is propagated. Everything said there applies here too: the errors
// returned without calling fn, the rule that fn must not call a method on the
// same buffer, the lock order for nesting onto a different one
// ([SecureBuffer.LockOrder]), and that a write through the slice while the
// buffer is read-only faults rather than returning [ErrReadOnly].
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
	if s.data() == nil {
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
	err := fn(s.data())
	runtime.KeepAlive(s.bufferState) // see WithBytes
	return err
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
// GOEXPERIMENT=runtimesecret builds, the garbage collector erases it when it
// finds that nothing references it any more — at a time nobody controls; a
// string you keep is never erased.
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
		Scrub(func() { str = string(b) }) //secmem:allow the string this method exists to return
		return nil
	}); err != nil {
		return "", err
	}
	return str, nil
}

// CopyOut copies bytes from the buffer into dst, starting at srcOffset.
// Returns the number of bytes copied, the smaller of len(dst) and
// Len()-srcOffset; copying fewer than len(dst) bytes is not an error.
//
// A partial copy is allowed: a dst shorter than what is left of the secret gets
// the first part of it, with a nil error. For the whole secret, compare the
// count with [SecureBuffer.Len].
//
// It is a random-access copy, not an [io.Reader]; the streaming counterpart is
// [SecureBuffer.WriteTo]. The caller is responsible for wiping dst. The copy is
// as exposed as dst is: on the Go heap it is unlocked and may be swapped or
// dumped.
//
// srcOffset must be in [0, Len). Returns [ErrDestroyed], [ErrWiped] or
// [ErrSealed] in those states.
func (s *SecureBuffer) CopyOut(dst []byte, srcOffset int) (int, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.rLock()
	defer s.mu.rUnlock()
	if s.data() == nil {
		return 0, ErrDestroyed
	}
	if s.wiped.Load() {
		return 0, ErrWiped
	}
	if s.sealed {
		return 0, ErrSealed
	}
	if srcOffset < 0 || srcOffset >= len(s.data()) {
		return 0, fmt.Errorf("secmem.SecureBuffer.CopyOut: srcOffset %d out of range [0, %d)", srcOffset, len(s.data()))
	}
	if s.closedAtRest {
		return s.copyClosed(dst, s.data()[srcOffset:])
	}
	return copy(dst, s.data()[srcOffset:]), nil
}

// CopyIn copies all of src into the buffer, starting at dstOffset, and returns
// the number of bytes written.
//
// dstOffset must be in [0, Len). If src is longer than Len()-dstOffset, CopyIn
// stores nothing and returns 0 and an error that matches [io.ErrShortBuffer] and
// gives both sizes: part of a secret is a different secret. An offset out of
// range is another error, also when it is exactly Len.
//
// It is a random-access copy, not an [io.Writer]; the streaming counterpart is
// [SecureBuffer.ReadFrom]. Unlike [NewBuffer] it does not wipe src. The
// exclusive lock is held for the copy, so it waits for in-flight borrows and
// cannot race a page-protection change.
//
// Returns [ErrDestroyed], [ErrWiped], [ErrSealed] or [ErrReadOnly] in those
// states.
func (s *SecureBuffer) CopyIn(src []byte, dstOffset int) (int, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.lock()
	defer s.mu.unlock()
	if s.data() == nil {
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
	if dstOffset < 0 || dstOffset >= len(s.data()) || len(src) > len(s.data())-dstOffset {
		return 0, copyInRefused(len(src), dstOffset, len(s.data()))
	}
	return s.store(s.data()[dstOffset:], src)
}

// copyInRefused is CopyIn's error for an offset outside the buffer or a source
// that does not fit. One function for both, because CopyIn has no room for
// another return statement (see store).
func copyInRefused(srcLen, dstOffset, bufLen int) error {
	if dstOffset < 0 || dstOffset >= bufLen {
		return fmt.Errorf("secmem.SecureBuffer.CopyIn: dstOffset %d out of range [0, %d)", dstOffset, bufLen)
	}
	return fmt.Errorf("secmem.SecureBuffer.CopyIn: src is %d bytes, only %d fit at dstOffset %d; nothing was stored: %w",
		srcLen, bufLen-dstOffset, dstOffset, io.ErrShortBuffer)
}

// ByteAt returns the byte at index i. An index outside [0, Len) is an error,
// not a panic. Returns [ErrDestroyed], [ErrWiped] or [ErrSealed] in those
// states.
func (s *SecureBuffer) ByteAt(i int) (byte, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // one secret byte still moves through a register; see WithBytes
	s.mu.rLock()
	defer s.mu.rUnlock()
	if s.data() == nil {
		return 0, ErrDestroyed
	}
	if s.wiped.Load() {
		return 0, ErrWiped
	}
	if s.sealed {
		return 0, ErrSealed
	}
	if i < 0 || i >= len(s.data()) {
		return 0, fmt.Errorf("secmem.SecureBuffer.ByteAt: index %d out of range [0, %d)", i, len(s.data()))
	}
	if s.closedAtRest {
		var one [1]byte
		_, err := s.copyClosed(one[:], s.data()[i:i+1])
		return one[0], err
	}
	return s.data()[i], nil
}

// SetByteAt sets the byte at index i to v. An index outside [0, Len) is an
// error, not a panic. Returns [ErrDestroyed], [ErrWiped], [ErrSealed] or
// [ErrReadOnly] in those states. Like [SecureBuffer.CopyIn] it takes the
// exclusive lock.
func (s *SecureBuffer) SetByteAt(i int, v byte) error {
	if s == nil || s.bufferState == nil {
		return ErrDestroyed
	}
	defer clearRegisters() // see ByteAt
	s.mu.lock()
	defer s.mu.unlock()
	if s.data() == nil {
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
	if i < 0 || i >= len(s.data()) {
		return fmt.Errorf("secmem.SecureBuffer.SetByteAt: index %d out of range [0, %d)", i, len(s.data()))
	}
	one := [1]byte{v}
	_, err := s.store(s.data()[i:i+1], one[:])
	return err
}

// ConstantTimeEqual compares the buffer contents with other in time that
// depends on the length but not on the contents. When the lengths differ it
// returns (false, nil) at once, so the length is not hidden. Returns false with
// [ErrDestroyed], [ErrWiped] or [ErrSealed] in those states.
func (s *SecureBuffer) ConstantTimeEqual(other []byte) (bool, error) {
	if s == nil || s.bufferState == nil {
		return false, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.rLock()
	defer s.mu.rUnlock()
	if s.data() == nil {
		return false, ErrDestroyed
	}
	if s.wiped.Load() {
		return false, ErrWiped
	}
	if s.sealed {
		return false, ErrSealed
	}
	if len(s.data()) != len(other) {
		return false, nil
	}
	if s.closedAtRest {
		return s.equalClosed(other)
	}
	return subtle.ConstantTimeCompare(s.data(), other) == 1, nil
}

// WriteTo implements [io.WriterTo]. It copies the buffer contents into a
// temporary heap slice under the read lock, releases the lock, then writes the
// copy to w, so a stalled network peer or slow pipe cannot block Destroy or
// [WipeAllSecrets].
//
// While the write is in progress the secret exists in ordinary Go heap memory,
// which is neither locked nor kept out of core dumps, and which WipeAllSecrets
// does not reach. That copy is wiped when w.Write returns or panics; copies w
// makes itself are out of reach. For network or pipe targets, set a write
// deadline to bound how long it lives.
//
// Returns the error of w.Write, or [ErrDestroyed], [ErrWiped] or [ErrSealed] in
// those states.
func (s *SecureBuffer) WriteTo(w io.Writer) (int64, error) {
	if s == nil || s.bufferState == nil {
		return 0, ErrDestroyed
	}
	defer clearRegisters() // see WithBytes
	s.mu.rLock()
	if s.data() == nil {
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
	tmp := make([]byte, len(s.data()))
	// Deferred so the heap copy is wiped on every outcome — including a
	// panicking io.Writer, which would otherwise unwind past an inline wipe.
	defer secureWipeSlice(tmp)
	copy(tmp, s.data())
	cerr := s.close()
	s.mu.rUnlock()
	if cerr != nil {
		return 0, cerr
	}

	n, err := w.Write(tmp)
	return int64(n), err
}

// ReadFrom implements [io.ReaderFrom], except that it stops when the buffer is
// full: it reads from r until it has Len bytes or r is at EOF, and overwrites
// the buffer from its start. It returns the number of bytes stored. If r ended
// with fewer than Len bytes the rest of the buffer keeps its old contents and
// the error is nil, so check the count.
//
// LONGER INPUT IS CUT: if r holds more than Len bytes, the first Len are stored,
// the error is nil and the rest stays unread. The count is then Len, exactly as
// for a source that fits. To notice, make the buffer one byte longer than the
// longest secret you accept: a count equal to Len means the input was too long.
// For a secret of a known, exact length there is [NewBufferFromReaderExact].
//
// Only a plain [io.EOF] is the end of r. Any other error is returned, and then
// nothing is stored: the buffer still holds exactly what it held before the
// call, and the count is how many bytes were taken from r. That includes
// [io.ErrUnexpectedEOF], which net/http returns for a response body that was
// cut off, and an error r returns together with its last bytes. A reader that
// keeps returning no data and no error fails with [io.ErrNoProgress].
//
// Returns [ErrDestroyed], [ErrWiped], [ErrSealed] or [ErrReadOnly] in those
// states. If the buffer got into one of them while r was read, or could not be
// opened, nothing is stored and the count is again how many bytes were taken from
// r: a repeat needs a fresh source.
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
	if s.data() == nil {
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
	size := len(s.data())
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
	if s.data() == nil {
		s.mu.unlock()
		return int64(n), ErrDestroyed
	}
	if s.wiped.Load() {
		s.mu.unlock()
		return int64(n), ErrWiped
	}
	if s.sealed {
		s.mu.unlock()
		return int64(n), ErrSealed
	}
	if s.readOnly {
		// Authoritative check: refuse rather than fault on the PROT_READ page.
		s.mu.unlock()
		return int64(n), ErrReadOnly
	}
	// From here the count returned is what was stored: a Truncate between the size
	// snapshot above and this copy leaves room for fewer bytes than were read.
	if err := s.open(); err != nil {
		s.mu.unlock()
		return int64(n), err
	}
	n = copy(s.data(), tmp[:n])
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
// source shorter than size gives a shorter buffer, never a zero-padded one.
// For a secret of a known, exact length use [NewBufferFromReaderExact].
//
// LONGER INPUT IS CUT: a source longer than size is read only up to size, the
// rest stays in r, and the error is nil. For a passphrase, a token or a file
// that means a different secret, accepted without a word. To notice, pass one
// byte more than the longest secret you accept, and refuse a buffer whose Len
// is that size:
//
//	buf, err := secmem.NewBufferFromReader(r, maxLen+1)
//	if err != nil {
//	    return err
//	}
//	if buf.Len() > maxLen {
//	    _ = buf.Destroy()
//	    return errors.New("secret is too long")
//	}
//
// It is not an error because finding out takes one more read: that would block
// on a pipe or terminal that stays open, take a byte from the next reader of a
// framed stream, and refuse every source without an end, such as
// [crypto/rand.Reader].
//
// A source that yields nothing at all is refused with [io.EOF] and no buffer:
// an empty key file is far more often a mistake than a secret, and unlike
// [SecureBuffer.ReadFrom], which follows [io.ReaderFrom] and reports (0, nil),
// a constructor can say so. Any other read error is returned with no buffer,
// [io.ErrUnexpectedEOF] from a source that was cut off included. The data passes
// through the Go heap on the way, as described at ReadFrom. Errors from
// allocating the buffer are those of [NewEmptyBuffer].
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

// NewBufferFromReaderExact allocates a SecureBuffer of size bytes and fills it
// from r, which must hold exactly size bytes and then end. Use it for a key
// whose length is known, in a file or a response body: [NewBufferFromReader]
// gives a shorter buffer for a short source and cuts a long one, both without
// an error.
//
// If r ends early the error matches [io.ErrUnexpectedEOF], also when r holds
// nothing at all: an empty source is a short one here, so there is one error to
// check for. It is never [io.EOF], which a caller reading several secrets could
// take for a regular end. If r holds more than size bytes the error says that
// the source is longer. Any other read error is returned as it is, also one
// that arrives with or after the last byte. Errors from allocating the buffer
// are those of [NewEmptyBuffer], and r is then not read.
//
// IT WAITS FOR THE END OF r: finding it takes one more read, for one byte
// beyond size. On a pipe, terminal or connection that stays open the call waits
// for that read. It does not suit a source without an end, such as
// [crypto/rand.Reader], which is always too long, nor a framed stream, whose
// next byte it would take. For those use [NewBufferFromReader].
//
// On every error there is no buffer. The data passes through the Go heap on the
// way, as described at [SecureBuffer.ReadFrom]; that copy, the extra byte
// included, is wiped on every outcome.
func NewBufferFromReaderExact(r io.Reader, size int, opts ...Option) (*SecureBuffer, error) {
	buf, err := NewEmptyBuffer(size, opts...)
	if err != nil {
		return nil, err
	}
	keep := false // as in NewBufferFromReader, also on a panic in r
	defer func() {
		if !keep {
			_ = buf.Destroy()
		}
	}()
	defer clearRegisters() // see WithBytes
	// One byte more than the secret: it stays unfilled only if r ends there.
	tmp := make([]byte, size+1)
	defer secureWipeSlice(tmp)
	n, err := readSource(r, tmp)
	switch {
	case err != nil:
		return nil, err
	case n < size:
		return nil, fmt.Errorf("secmem.NewBufferFromReaderExact: the source ended after %d of %d bytes: %w", n, size, io.ErrUnexpectedEOF)
	case n > size:
		return nil, fmt.Errorf("secmem.NewBufferFromReaderExact: the source is longer than %d bytes", size)
	}
	if _, err := buf.CopyIn(tmp[:size], 0); err != nil {
		return nil, err
	}
	keep = true
	return buf, nil
}

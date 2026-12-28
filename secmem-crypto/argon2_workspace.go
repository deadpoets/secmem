// argon2_workspace.go: Argon2 with its working state in locked memory,
// reused across derivations.
//
// [Argon2Into] wipes Argon2's working state after every call, but during the
// call that state is ordinary Go heap: pageable, part of a core dump, and
// unknown to secmem's registry. [Argon2Workspace] moves the whole working set
// into one [secmem.SecureBuffer] — locked, guard-paged, excluded from dumps
// where the platform allows, registered for the emergency wipes — and keeps
// it for reuse, because creating and destroying a locked 64 MiB mapping costs
// about as much as the derivation itself. [Argon2Pool] holds several for
// concurrent callers with a fixed ceiling on locked memory.
//
// Neither falls back to the heap, for the workspace or for any input: the
// password, salt, Secret and Data are hashed into H0 block by block inside
// the locked region whatever their length. A host whose lock budget cannot
// hold the workspace fails at construction, before the first login, with the
// platform's error; raise the budget with [secmem.EnsureMemlockLimit] at
// startup, as for any other large SecureBuffer. A caller that wants the
// heap behaviour has [Argon2Into], and is told by that function's doc what
// it does not get.

package secmemcrypto

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"

	"github.com/deadpoets/secmem"
	"github.com/deadpoets/secmem/secmem-crypto/internal/argon2"
)

// Argon2Workspace is a locked, reusable working set for one Argon2 cost
// profile. Create one with [NewArgon2Workspace], derive with
// [Argon2Workspace.Derive] as many times as needed, and
// [Argon2Workspace.Destroy] it when done. One derivation runs at a time;
// concurrent Derive calls queue, and [Argon2Workspace.DeriveContext] can
// leave the queue.
//
// Between derivations the region holds zeros: every Derive ends with
// secmem's cache-flushing wipe over the whole region, whether or not it
// succeeded, so an idle workspace carries nothing. Destroy applies the
// SecureBuffer's full wipe and unmaps.
//
// Suite: not CNSA. Not NIST-approved. CNSA 2.0 names no function for passwords.
type Argon2Workspace struct {
	mem     *secmem.SecureBuffer
	memory  uint32
	threads uint8
	// busy is a one-slot semaphore, held for a derivation and for Destroy.
	// A channel and not a sync.Mutex so that a queued DeriveContext can
	// stop waiting when its context ends.
	busy chan struct{}
}

// NewArgon2Workspace allocates a locked workspace for the given cost
// profile (memory in KiB, threads lanes; the same rounding as
// [Argon2Params]). It fails, rather than degrading to the heap, when the
// process cannot lock that much memory: the error wraps the platform's.
// opts may carry [BufferOptions] for the workspace's buffer.
func NewArgon2Workspace(memory uint32, threads uint8, opts ...Option) (*Argon2Workspace, error) {
	o := resolveOptions(opts)
	if err := o.checkFIPS("secmemcrypto: argon2 workspace"); err != nil {
		return nil, err
	}
	if threads < 1 {
		return nil, fmt.Errorf("secmemcrypto: argon2 workspace: threads (parallelism) must be >= 1, got %d", threads)
	}
	if uint64(memory)*1024 > math.MaxInt-1<<20 {
		return nil, fmt.Errorf("secmemcrypto: argon2 workspace: memory %d KiB exceeds the address space", memory)
	}
	buf, err := o.buf.newEmptyBuffer(argon2.WorkspaceSize(memory, threads))
	if err != nil {
		return nil, fmt.Errorf("secmemcrypto: argon2 workspace: %w", err)
	}
	return &Argon2Workspace{mem: buf, memory: memory, threads: threads, busy: make(chan struct{}, 1)}, nil
}

// Size is the number of locked bytes the workspace holds, 0 for a nil workspace.
func (w *Argon2Workspace) Size() int {
	if w == nil {
		return 0
	}
	return w.mem.Len()
}

// Derive is [Argon2Into] with the derivation's working state in this
// workspace instead of a fresh heap allocation. p.Memory and p.Threads must
// equal the values the workspace was created with; p.Mode, p.Time, p.Secret
// and p.Data are free per call. Everything [Argon2Into] documents about
// output, validation and the borrow of out holds here too.
//
// Two SecureBuffers are borrowed for the call, the workspace's and out;
// they are acquired in ascending [secmem.SecureBuffer.LockOrder], the
// module's rule for every two-buffer operation, so Derive cannot deadlock
// against another ordered borrow. If the password or Secret is itself
// borrowed from a third SecureBuffer, that outer borrow is the caller's,
// and must come first in LockOrder.
func (w *Argon2Workspace) Derive(password, salt []byte, p Argon2Params, out *secmem.SecureBuffer) error {
	return w.DeriveContext(context.Background(), password, salt, p, out)
}

// DeriveContext is [Argon2Workspace.Derive] that gives up when ctx ends.
//
// ctx is honoured in two places: while the call waits for another
// derivation on this workspace to finish, and between the slices of its own
// derivation. Argon2 runs four slices per pass, so a derivation that has
// started returns at most one slice, 1/(4·Time) of its work, after ctx ends;
// a slice in progress is never interrupted. That is a few milliseconds at
// the package defaults on a desktop and proportionally more at higher costs,
// so use it to shed work nobody is waiting for, not as a deadline with a
// tight bound.
//
// When ctx ends first the error wraps ctx.Err(), out is exactly as it was
// before the call, and the workspace has been wiped just as after a
// completed derivation and is ready for the next one. A nil ctx is an error.
func (w *Argon2Workspace) DeriveContext(ctx context.Context, password, salt []byte, p Argon2Params, out *secmem.SecureBuffer) error {
	if ctx == nil {
		return errors.New("secmemcrypto: argon2 derive: nil context")
	}
	if w == nil || w.busy == nil {
		return fmt.Errorf("secmemcrypto: argon2 workspace: %w", secmem.ErrDestroyed)
	}
	mode, err := validateArgon2(password, salt, p, out)
	if err != nil {
		return err
	}
	if p.Memory != w.memory || p.Threads != w.threads {
		return fmt.Errorf("secmemcrypto: argon2 workspace: params memory=%d threads=%d do not match the workspace (memory=%d threads=%d)",
			p.Memory, p.Threads, w.memory, w.threads)
	}

	// Checked before the select so that a context which has already ended
	// never starts a derivation: select picks at random among ready cases.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("secmemcrypto: argon2 derive: %w", err)
	}
	select {
	case w.busy <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("secmemcrypto: argon2 derive: %w", ctx.Err())
	}
	defer func() { <-w.busy }()

	first, second := w.mem, out
	if first.LockOrder() > second.LockOrder() {
		first, second = second, first
	}
	err = first.WithBytesErr(func(a []byte) error {
		return second.WithBytesErr(func(b []byte) error {
			region, dst := a, b
			if first != w.mem {
				region, dst = b, a
			}
			ws := argon2.Bind(region, w.memory, w.threads)
			defer ws.Wipe()
			if !argon2.DeriveCancellable(dst, mode, password, salt, p.Secret, p.Data, p.Time, ws, ctx.Done()) {
				return ctx.Err()
			}
			return nil
		})
	})
	if err != nil {
		return fmt.Errorf("secmemcrypto: argon2 derive: %w", err)
	}
	return nil
}

// Destroy wipes and unmaps the workspace. It waits for an in-flight
// derivation to finish. Derive after Destroy returns an error wrapping
// [secmem.ErrDestroyed]. On a nil or zero-value workspace it does nothing.
func (w *Argon2Workspace) Destroy() error {
	if w == nil || w.busy == nil {
		return nil
	}
	w.busy <- struct{}{}
	defer func() { <-w.busy }()
	return w.mem.Destroy()
}

// Argon2Pool is a fixed set of [Argon2Workspace] values for concurrent
// callers.
// Its size is the ceiling on simultaneous derivations and therefore on
// locked memory (size × [Argon2Workspace.Size]); a Derive that finds every
// workspace busy waits for one. All workspaces are allocated up front, so
// a lock budget that cannot hold the pool fails in [NewArgon2Pool], not on
// a later request.
//
// Suite: not CNSA. Not NIST-approved. CNSA 2.0 names no function for passwords.
type Argon2Pool struct {
	free chan *Argon2Workspace
	all  []*Argon2Workspace
	mu   sync.Mutex
	done bool
}

// NewArgon2Pool allocates size locked workspaces for the given cost
// profile. On any failure the workspaces already allocated are destroyed
// and the error is returned. opts are passed to [NewArgon2Workspace] for
// each one.
func NewArgon2Pool(size int, memory uint32, threads uint8, opts ...Option) (*Argon2Pool, error) {
	if size < 1 {
		return nil, fmt.Errorf("secmemcrypto: argon2 pool: size must be >= 1, got %d", size)
	}
	p := &Argon2Pool{free: make(chan *Argon2Workspace, size)}
	for i := 0; i < size; i++ {
		ws, err := NewArgon2Workspace(memory, threads, opts...)
		if err != nil {
			_ = p.Destroy()
			return nil, onePrefix(fmt.Sprintf("secmemcrypto: argon2 pool: workspace %d of %d", i+1, size), err)
		}
		p.all = append(p.all, ws)
		p.free <- ws
	}
	return p, nil
}

// Len is the number of workspaces in the pool, 0 for a nil one.
func (p *Argon2Pool) Len() int {
	if p == nil {
		return 0
	}
	return len(p.all)
}

// Derive runs [Argon2Workspace.Derive] on the first free workspace, waiting
// for one if all are busy.
func (p *Argon2Pool) Derive(password, salt []byte, params Argon2Params, out *secmem.SecureBuffer) error {
	return p.DeriveContext(context.Background(), password, salt, params, out)
}

// DeriveContext is [Argon2Pool.Derive] that gives up when ctx ends: while
// it waits for a free workspace, which is where a caller behind a busy pool
// spends its time, and then as [Argon2Workspace.DeriveContext] describes. A
// call that stops waiting never took a workspace, so the pool is as it was.
// The error wraps ctx.Err() and out is untouched. A nil ctx is an error.
func (p *Argon2Pool) DeriveContext(ctx context.Context, password, salt []byte, params Argon2Params, out *secmem.SecureBuffer) error {
	if ctx == nil {
		return errors.New("secmemcrypto: argon2 pool: nil context")
	}
	if p == nil || p.free == nil { // a receive from a nil channel never returns
		return fmt.Errorf("secmemcrypto: argon2 pool: %w", secmem.ErrDestroyed)
	}
	p.mu.Lock()
	done := p.done
	p.mu.Unlock()
	if done {
		return fmt.Errorf("secmemcrypto: argon2 pool: %w", secmem.ErrDestroyed)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("secmemcrypto: argon2 pool: %w", err)
	}
	var ws *Argon2Workspace
	select {
	case w, ok := <-p.free:
		if !ok {
			return fmt.Errorf("secmemcrypto: argon2 pool: %w", secmem.ErrDestroyed)
		}
		ws = w
	case <-ctx.Done():
		return fmt.Errorf("secmemcrypto: argon2 pool: %w", ctx.Err())
	}
	defer func() { p.free <- ws }()
	return ws.DeriveContext(ctx, password, salt, params, out)
}

// Destroy waits for in-flight derivations, then destroys every workspace.
// It returns the first destroy error, if any; Derive after Destroy returns
// an error wrapping [secmem.ErrDestroyed]. A second Destroy returns nil at
// once: it does not wait for the first to finish. On a nil or zero-value pool
// it does nothing.
func (p *Argon2Pool) Destroy() error {
	if p == nil || p.free == nil {
		return nil
	}
	p.mu.Lock()
	if p.done {
		p.mu.Unlock()
		return nil
	}
	p.done = true
	p.mu.Unlock()

	// Take every workspace back; each receive waits for one in-flight
	// derivation to return its workspace. A Derive that raced past the done
	// check and took a workspace returns it here too, so nothing is left
	// out and the channel can be closed without a send racing it.
	for range p.all {
		<-p.free
	}
	close(p.free)

	var first error
	for _, ws := range p.all {
		if err := ws.Destroy(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// validateArgon2 is the parameter check shared by [Argon2Into] and
// [Argon2Workspace.Derive]: every input the functions can check is an
// error, never a panic.
func validateArgon2(password, salt []byte, p Argon2Params, out *secmem.SecureBuffer) (argon2.Mode, error) {
	if out == nil {
		return 0, errors.New("secmemcrypto: nil output buffer")
	}
	if err := bufferGone(out); err != nil {
		return 0, fmt.Errorf("secmemcrypto: argon2 derive: %w", err)
	}
	if p.Time < 1 {
		return 0, fmt.Errorf("secmemcrypto: argon2 derive: time (passes) must be >= 1, got %d", p.Time)
	}
	if p.Threads < 1 {
		return 0, fmt.Errorf("secmemcrypto: argon2 derive: threads (parallelism) must be >= 1, got %d", p.Threads)
	}
	var mode argon2.Mode
	switch p.Mode {
	case Argon2id:
		mode = argon2.ModeID
	case Argon2i:
		mode = argon2.ModeI
	case Argon2d:
		mode = argon2.ModeD
	default:
		return 0, fmt.Errorf("secmemcrypto: argon2 derive: unknown mode %d", p.Mode)
	}
	size := out.Len()
	if size <= 0 {
		return 0, errors.New("secmemcrypto: empty output buffer")
	}
	if uint64(size) > math.MaxUint32 {
		return 0, fmt.Errorf("secmemcrypto: output too large: %d", size)
	}
	for _, in := range []struct {
		name string
		b    []byte
	}{{"password", password}, {"salt", salt}, {"secret", p.Secret}, {"data", p.Data}} {
		if uint64(len(in.b)) > math.MaxUint32 {
			return 0, fmt.Errorf("secmemcrypto: argon2 derive: %s too long: %d bytes", in.name, len(in.b))
		}
	}
	// The matrix is Memory KiB of 1 KiB blocks; on a 32-bit platform a
	// large request overflows int before make can refuse it.
	if uint64(p.Memory)*1024 > math.MaxInt-1<<20 {
		return 0, fmt.Errorf("secmemcrypto: argon2 derive: memory %d KiB exceeds the address space", p.Memory)
	}
	return mode, nil
}

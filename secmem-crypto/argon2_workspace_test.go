package secmemcrypto

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	xargon2 "golang.org/x/crypto/argon2"

	"github.com/deadpoets/secmem"
	"github.com/deadpoets/secmem/secmem-crypto/internal/argon2"
)

// Small profile for the tests: 64 KiB of matrix keeps them inside the
// default lock budget of every CI runner. The full profile has its own test
// that raises the budget first and skips if it cannot.
const (
	wsTestMemory  = 64
	wsTestThreads = 2
)

func newWorkspaceOrSkip(t *testing.T, memory uint32, threads uint8) *Argon2Workspace {
	t.Helper()
	ws, err := NewArgon2Workspace(memory, threads)
	if err != nil {
		t.Skipf("NewArgon2Workspace(%d, %d): %v", memory, threads, err)
	}
	t.Cleanup(func() { _ = ws.Destroy() })
	return ws
}

func TestArgon2Workspace_MatchesArgon2IntoAndXCrypto(t *testing.T) {
	ws := newWorkspaceOrSkip(t, wsTestMemory, wsTestThreads)
	password, salt := []byte("password"), []byte("0123456789abcdef")
	for i, p := range []Argon2Params{
		{Time: 1, Memory: wsTestMemory, Threads: wsTestThreads},
		{Time: 2, Memory: wsTestMemory, Threads: wsTestThreads, Secret: []byte("pepper")},
		{Mode: Argon2i, Time: 1, Memory: wsTestMemory, Threads: wsTestThreads, Data: []byte("ctx")},
		{Mode: Argon2d, Time: 1, Memory: wsTestMemory, Threads: wsTestThreads},
	} {
		out := newTestBuffer(t, 32)
		if err := ws.Derive(password, salt, p, out); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("case %d: Derive: %v", i, err)
		}
		got := readBuf(t, out)
		ref := newTestBuffer(t, 32)
		if err := Argon2Into(password, salt, p, ref); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("case %d: Argon2Into: %v", i, err)
		}
		if want := readBuf(t, ref); !bytes.Equal(got, want) {
			t.Errorf("case %d: workspace %x != Argon2Into %x", i, got, want)
		}
		if p.Mode == Argon2id && p.Secret == nil && p.Data == nil {
			if want := xargon2.IDKey(password, salt, p.Time, p.Memory, p.Threads, 32); !bytes.Equal(got, want) {
				t.Errorf("case %d: workspace %x != x/crypto %x", i, got, want)
			}
		}
	}
}

// TestArgon2Workspace_LockOrderBothWays derives with out registered before
// the workspace and after it, so both branches of the LockOrder swap run.
func TestArgon2Workspace_LockOrderBothWays(t *testing.T) {
	before := newTestBuffer(t, 32)
	ws := newWorkspaceOrSkip(t, wsTestMemory, wsTestThreads)
	after := newTestBuffer(t, 32)
	p := Argon2Params{Time: 1, Memory: wsTestMemory, Threads: wsTestThreads}
	for name, out := range map[string]*secmem.SecureBuffer{"before": before, "after": after} {
		if err := ws.Derive([]byte("p"), []byte("0123456789abcdef"), p, out); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("%s: %v", name, err)
		}
	}
	if !bytes.Equal(readBuf(t, before), readBuf(t, after)) {
		t.Fatal("the two derivations differ")
	}
}

func TestArgon2Workspace_Errors(t *testing.T) {
	ws := newWorkspaceOrSkip(t, wsTestMemory, wsTestThreads)
	out := newTestBuffer(t, 32)
	if err := ws.Derive([]byte("p"), []byte("s"), Argon2Params{Time: 1, Memory: wsTestMemory + 8, Threads: wsTestThreads}, out); err == nil {
		t.Error("memory mismatch: no error")
	}
	if err := ws.Derive([]byte("p"), []byte("s"), Argon2Params{Time: 1, Memory: wsTestMemory, Threads: wsTestThreads + 1}, out); err == nil {
		t.Error("threads mismatch: no error")
	}
	if err := ws.Derive([]byte("p"), []byte("s"), Argon2Params{Time: 0, Memory: wsTestMemory, Threads: wsTestThreads}, out); err == nil {
		t.Error("time=0: no error")
	}
	if _, err := NewArgon2Workspace(wsTestMemory, 0); err == nil {
		t.Error("threads=0: no error")
	}
	if err := ws.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}
	err := ws.Derive([]byte("p"), []byte("s"), Argon2Params{Time: 1, Memory: wsTestMemory, Threads: wsTestThreads}, out)
	if !errors.Is(err, secmem.ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Errorf("Derive after Destroy: err = %v, want ErrDestroyed", err)
	}
}

// TestArgon2Workspace_WipedAfterDerive reads the locked region back after a
// derivation and requires it to be all zero: the between-use wipe is what
// makes an idle workspace carry nothing. (The wipe is deferred, so the
// failure path is the same code; a mid-derivation failure cannot be forced
// deterministically from outside, and the deferral is the reviewable
// proof for it.)
func TestArgon2Workspace_WipedAfterDerive(t *testing.T) {
	ws := newWorkspaceOrSkip(t, wsTestMemory, wsTestThreads)
	out := newTestBuffer(t, 32)
	p := Argon2Params{Time: 1, Memory: wsTestMemory, Threads: wsTestThreads}
	if err := ws.Derive([]byte("p"), []byte("0123456789abcdef"), p, out); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	var dirty bool
	_ = ws.mem.WithBytesErr(func(b []byte) error {
		for _, v := range b {
			if v != 0 {
				dirty = true
				break
			}
		}
		return nil
	})
	if dirty {
		t.Fatal("workspace region holds residue after a successful Derive")
	}
}

func TestArgon2Pool_ConcurrentDerivationsAgree(t *testing.T) {
	// Two workspaces plus eight page-granular output buffers exceed the
	// default lock quota on Windows; raising it is what a program using a
	// pool does at startup, so the test does the same. EnsureMemlockLimit
	// returns what it achieved alongside any error, so the test skips only
	// when that is short of what it needs, not on a hard limit below the
	// generous figure it asked for.
	needLocked := uint64(2*argon2.WorkspaceSize(wsTestMemory, wsTestThreads)) + 8*64<<10
	if achieved, err := secmem.EnsureMemlockLimit(32 << 20); achieved < needLocked {
		t.Skipf("lock budget %d bytes, need %d: %v", achieved, needLocked, err)
	}
	pool, err := NewArgon2Pool(2, wsTestMemory, wsTestThreads)
	if err != nil {
		t.Skipf("NewArgon2Pool: %v", err)
	}
	t.Cleanup(func() { _ = pool.Destroy() })
	if pool.Len() != 2 {
		t.Fatalf("Len = %d, want 2", pool.Len())
	}
	password, salt := []byte("password"), []byte("0123456789abcdef")
	p := Argon2Params{Time: 1, Memory: wsTestMemory, Threads: wsTestThreads}
	want := xargon2.IDKey(password, salt, p.Time, p.Memory, p.Threads, 32)

	const callers = 8
	outs := make([]*secmem.SecureBuffer, callers)
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		outs[i] = newTestBuffer(t, 32)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = pool.Derive(password, salt, p, outs[i])
		}(i)
	}
	wg.Wait()
	for i := range outs {
		if errs[i] != nil {
			t.Errorf("caller %d: %v", i, errs[i])
		} else if got := readBuf(t, outs[i]); !bytes.Equal(got, want) {
			t.Errorf("caller %d: %x, want %x", i, got, want)
		}
	}

	if err := pool.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}
	if err := pool.Derive(password, salt, p, newTestBuffer(t, 32)); !errors.Is(err, secmem.ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Errorf("Derive after Destroy: %v, want ErrDestroyed", err)
	}
	if err := pool.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Errorf("second Destroy: %v", err)
	}
}

func TestArgon2Pool_Errors(t *testing.T) {
	if _, err := NewArgon2Pool(0, wsTestMemory, wsTestThreads); err == nil {
		t.Error("size=0: no error")
	}
	if _, err := NewArgon2Pool(1, wsTestMemory, 0); err == nil {
		t.Error("threads=0: no error")
	}
}

// TestArgon2Workspace_FullProfile runs the package defaults (64 MiB) in a
// locked workspace. It raises the lock budget first and skips, not fails,
// when the host refuses: an environment condition.
func TestArgon2Workspace_FullProfile(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	needLocked := uint64(argon2.WorkspaceSize(Argon2Memory, Argon2Threads)) + 1<<20
	if achieved, err := secmem.EnsureMemlockLimit(256 << 20); achieved < needLocked {
		t.Skipf("lock budget %d bytes, need %d: %v", achieved, needLocked, err)
	}
	ws := newWorkspaceOrSkip(t, Argon2Memory, Argon2Threads)
	out := newTestBuffer(t, 32)
	password, salt := []byte("password"), []byte("0123456789abcdef")
	p := Argon2Params{Time: Argon2Time, Memory: Argon2Memory, Threads: Argon2Threads}
	if err := ws.Derive(password, salt, p, out); err != nil {
		skipIfLockRefused(t, err)
		t.Fatal(err)
	}
	if want := xargon2.IDKey(password, salt, Argon2Time, Argon2Memory, Argon2Threads, 32); !bytes.Equal(readBuf(t, out), want) {
		t.Fatal("full-profile derivation differs from x/crypto")
	}
}

// BenchmarkArgon2_HeapVsWorkspace compares the per-call heap path, the
// reused locked workspace, and x/crypto at the package defaults.
//
// Measured 2026-09-07 on an Intel Core Ultra 7 265KF, Go 1.26.5,
// windows/amd64, -benchtime=5x -count=3: x/crypto 29.1-31.0 ms; heap
// Argon2Into 34.8-35.5 ms; reused workspace 35.3-38.0 ms; workspace
// created and destroyed per call 65.8-68.6 ms (locking 64 MiB is ~14 ms,
// the full destroy wipe and unmap ~24 ms). Reuse costs the same as the
// heap path; residence is what it buys.
func BenchmarkArgon2_HeapVsWorkspace(b *testing.B) {
	if _, err := secmem.EnsureMemlockLimit(256 << 20); err != nil {
		b.Skipf("EnsureMemlockLimit: %v", err)
	}
	password, salt := []byte("password"), []byte("0123456789abcdef")
	p := Argon2Params{Time: Argon2Time, Memory: Argon2Memory, Threads: Argon2Threads}
	out, err := secmem.NewEmptyBuffer(32)
	if err != nil {
		b.Skip(err)
	}
	defer out.Destroy()

	b.Run("heap/Argon2Into", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if err := Argon2Into(password, salt, p, out); err != nil {
				skipIfLockRefused(b, err)
				b.Fatal(err)
			}
		}
	})
	b.Run("locked/Workspace.Derive", func(b *testing.B) {
		ws, err := NewArgon2Workspace(p.Memory, p.Threads)
		if err != nil {
			b.Skip(err)
		}
		defer ws.Destroy()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := ws.Derive(password, salt, p, out); err != nil {
				skipIfLockRefused(b, err)
				b.Fatal(err)
			}
		}
	})
	b.Run("locked/NewArgon2Workspace+Derive+Destroy", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			ws, err := NewArgon2Workspace(p.Memory, p.Threads)
			if err != nil {
				b.Skip(err)
			}
			if err := ws.Derive(password, salt, p, out); err != nil {
				skipIfLockRefused(b, err)
				b.Fatal(err)
			}
			_ = ws.Destroy()
		}
	})
	b.Run("x/crypto/IDKey", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			_ = xargon2.IDKey(password, salt, p.Time, p.Memory, p.Threads, 32)
		}
	})
}

// TestArgon2_DestroyNilAndZero: Destroy does nothing on a nil or zero-value
// workspace or pool, so a defer placed before the error check is harmless. A
// zero-value workspace used to block for ever.
func TestArgon2_DestroyNilAndZero(t *testing.T) {
	var ws *Argon2Workspace
	var pool *Argon2Pool
	for name, destroy := range map[string]func() error{
		"nil workspace":  ws.Destroy,
		"zero workspace": new(Argon2Workspace).Destroy,
		"nil pool":       pool.Destroy,
		"zero pool":      new(Argon2Pool).Destroy,
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan any, 1)
			go func() {
				defer func() {
					if p := recover(); p != nil {
						done <- p
					}
				}()
				done <- destroy()
			}()
			select {
			case got := <-done:
				if got != nil {
					t.Errorf("Destroy: %v, want nil", got)
				}
			case <-time.After(10 * time.Second):
				t.Error("Destroy is blocked")
			}
		})
	}
}

// TestArgon2_DeriveNilAndZero: a derivation on a nil or zero-value workspace or
// pool is refused. A zero-value pool used to wait for ever.
func TestArgon2_DeriveNilAndZero(t *testing.T) {
	out, err := secmem.NewEmptyBuffer(32)
	if err != nil {
		t.Skipf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = out.Destroy() }()
	password, salt := []byte("password"), []byte("0123456789abcdef")
	params := Argon2Params{Time: 1, Memory: 64, Threads: 1}

	var ws *Argon2Workspace
	var pool *Argon2Pool
	if n := pool.Len(); n != 0 {
		t.Errorf("Len of a nil pool = %d", n)
	}
	if n := ws.Size(); n != 0 {
		t.Errorf("Size of a nil workspace = %d", n)
	}
	type derive func(context.Context, []byte, []byte, Argon2Params, *secmem.SecureBuffer) error
	for name, fn := range map[string]derive{
		"nil workspace":  ws.DeriveContext,
		"zero workspace": new(Argon2Workspace).DeriveContext,
		"nil pool":       pool.DeriveContext,
		"zero pool":      new(Argon2Pool).DeriveContext,
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := fn(ctx, password, salt, params, out); !errors.Is(err, secmem.ErrDestroyed) {
				t.Errorf("got %v, want an error matching ErrDestroyed", err)
			}
		})
	}
}

//go:build linux || darwin || windows

package secmem

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

const lockBudgetChildEnv = "SECMEM_TEST_LOCK_BUDGET_CHILD"

// inLockBudgetChild reports whether this process is the child that may change its
// lock budget. In the parent it runs the calling test again in such a child, and
// passes on the child's failure or skip.
func inLockBudgetChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv(lockBudgetChildEnv) != "" {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), lockBudgetChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "--- SKIP") {
		t.Skipf("child skipped:\n%s", out)
	}
	return false
}

// TestErrLockBudget_EveryPath spends a lock budget for real and checks that
// every call that then cannot lock matches ErrLockBudget and the system's own
// error, and works again once there is budget. The budget is a small one the
// test sets itself, so this does not depend on the machine's. It is
// process-wide, so the body runs in a re-executed child.
func TestErrLockBudget_EveryPath(t *testing.T) {
	if !inLockBudgetChild(t) {
		return
	}

	limitLockBudget, restoreLockBudget := lockBudgetControls(t)
	var fill []*SecureBuffer
	spend := func() {
		t.Helper()
		limitLockBudget()
		for range 200 { // far more pages than the budget set above
			b, err := NewEmptyBuffer(1)
			if err != nil {
				requireLockBudget(t, "the allocation that spent the budget", err)
				return
			}
			fill = append(fill, b)
		}
		t.Fatal("the lock budget is not enforced")
	}
	giveBack := func() {
		for _, b := range fill {
			_ = b.Destroy()
		}
		fill = nil
		restoreLockBudget()
	}

	const secret = "a secret of the test"
	newBuf := func(opts ...Option) *SecureBuffer {
		t.Helper()
		b, err := NewBuffer([]byte(secret), opts...)
		if err != nil {
			skipIfLockRefused(t, err) // the machine's own budget is smaller still
			t.Fatalf("NewBuffer within the budget: %v", err)
		}
		t.Cleanup(func() { _ = b.Destroy() })
		return b
	}
	requireSecret := func(what string, b *SecureBuffer) {
		t.Helper()
		if ok, err := b.ConstantTimeEqual([]byte(secret)); !ok || err != nil {
			t.Errorf("%s: the buffer does not hold its secret any more (%v)", what, err)
		}
	}
	sealed, closed := newBuf(), newBuf(WithClosedAtRest())

	spend()
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"NewBuffer", func() error { _, err := NewBuffer([]byte(secret)); return err }},
		{"NewBuffer without memfd_secret", func() error { _, err := NewBuffer([]byte(secret), WithoutMemfdSecret()); return err }},
		{"NewBuffer closed at rest", func() error { _, err := NewBuffer([]byte(secret), WithClosedAtRest()); return err }},
		{"NewEmptyBuffer", func() error { _, err := NewEmptyBuffer(1); return err }},
		{"NewBufferFromReader", func() error { _, err := NewBufferFromReader(strings.NewReader("x"), 1); return err }},
		{"NewBufferFromReaderExact", func() error { _, err := NewBufferFromReaderExact(strings.NewReader("x"), 1); return err }},
		{"NewSecret", func() error { _, err := NewSecret([]byte(secret)); return err }},
		{"NewArena", func() error { _, err := NewArena(16, 2); return err }},
		{"Probe", func() error { return Probe().ProbeErr }},
		{"the first Seal, which locks the prekey", sealed.Seal},
	} {
		requireLockBudget(t, tc.name, tc.call())
	}
	giveBack()
	requireSecret("after a refused Seal", sealed)
	if err := sealed.Seal(); err != nil {
		t.Fatalf("Seal with the budget back: %v", err)
	}

	// Only Windows drops the lock of an inaccessible page and has to take it
	// again. Elsewhere these must not notice the spent budget.
	spend()
	unsealErr := sealed.Unseal()
	called := false
	borrowErr := closed.WithBytes(func([]byte) { called = true })
	if relocksPages {
		requireLockBudget(t, "Unseal", unsealErr)
		requireLockBudget(t, "a use of a closed-at-rest buffer", borrowErr)
		if called {
			t.Error("a closed-at-rest buffer was handed out without its page lock")
		}
	} else if unsealErr != nil || borrowErr != nil || !called {
		t.Errorf("with the budget spent: Unseal = %v, WithBytes = %v (callback ran: %v)", unsealErr, borrowErr, called)
	}
	giveBack()
	if err := sealed.Unseal(); err != nil {
		t.Fatalf("Unseal with the budget back: %v", err)
	}
	requireSecret("after Unseal", sealed)
	requireSecret("closed at rest", closed)
}

func requireLockBudget(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrLockBudget) {
		t.Errorf("%s: %v, want a match for ErrLockBudget", what, err)
	}
	if !errors.Is(err, errOverLockBudget) {
		t.Errorf("%s: %v, want a match for the system's error (%v)", what, err, errOverLockBudget)
	}
}

// TestNewBuffer_WipesInputOnFailure pins the constructor contract on its error
// paths: raw is zeroed there too. Otherwise the caller's plaintext stays in an
// ordinary heap slice that they were told is wiped, and so would not wipe
// themselves. A lock budget smaller than the secret makes the allocation fail.
func TestNewBuffer_WipesInputOnFailure(t *testing.T) {
	if !inLockBudgetChild(t) {
		return
	}
	limitLockBudget, restoreLockBudget := lockBudgetControls(t)
	raw := bytes.Repeat([]byte{0x5A}, 1<<20)
	limitLockBudget()
	_, err := NewBuffer(raw)
	restoreLockBudget()
	requireLockBudget(t, "NewBuffer over the budget", err)
	if left := len(raw) - bytes.Count(raw, []byte{0}); left > 0 {
		t.Errorf("NewBuffer failed (%v) and left %d of %d plaintext bytes in the caller's slice", err, left, len(raw))
	}
}

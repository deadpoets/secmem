//go:build linux || darwin || windows

package secmem

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"unsafe"
)

// captureDefaultLog points the default logger at a buffer for the test.
func captureDefaultLog(t *testing.T) *lockedBuffer {
	t.Helper()
	logged := new(lockedBuffer)
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logged, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return logged
}

// newOverrunBuffer makes a buffer whose canary has been overwritten, so that
// WipeAllSecrets reports ErrCanaryViolation for it.
func newOverrunBuffer(t *testing.T) *SecureBuffer {
	t.Helper()
	buf, err := NewBuffer(bytes.Clone(destroyWipeSecret), WithInsecureFallback())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	t.Cleanup(func() { _ = buf.Destroy() })
	corruptCanary(uintptr(unsafe.Pointer(&buf.region().inner[0])) + uintptr(cap(buf.data())))
	return buf
}

func requireWipeProblemLogged(t *testing.T, out string) {
	t.Helper()
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, ErrCanaryViolation.Error()) {
		t.Errorf("the canary violation the wipe found was not logged as an error; logged:\n%s", out)
	}
	if strings.Contains(out, string(destroyWipeSecret[:8])) {
		t.Errorf("the log holds the secret:\n%s", out)
	}
}

// TestWipeForSignal_LogsTheWipeError: the handler is the only caller of this
// wipe, so an error it drops is one nobody ever sees, and the process is about
// to end.
func TestWipeForSignal_LogsTheWipeError(t *testing.T) {
	logged := captureDefaultLog(t)
	buf := newOverrunBuffer(t)
	wipeForSignal(os.Interrupt)
	requireWipeProblemLogged(t, logged.String())
	if err := buf.WithBytes(func([]byte) {}); !errors.Is(err, ErrWiped) {
		t.Errorf("WithBytes after the wipe = %v, want ErrWiped", err)
	}

	// Without a problem there is nothing to say.
	quiet := captureDefaultLog(t)
	wipeForSignal(os.Interrupt)
	if out := quiet.String(); out != "" {
		t.Errorf("a clean wipe logged:\n%s", out)
	}
}

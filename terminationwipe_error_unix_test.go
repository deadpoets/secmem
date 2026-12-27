//go:build linux || darwin

package secmem

import (
	"os"
	"syscall"
	"testing"
	"time"
)

// TestInstallTerminationWipe_TerminatesAfterAWipeError delivers a real signal
// to the installed handler while one buffer's wipe reports an error: the error
// is logged and the signal is still re-raised.
func TestInstallTerminationWipe_TerminatesAfterAWipeError(t *testing.T) {
	logged := captureDefaultLog(t)
	newOverrunBuffer(t)

	reraised := make(chan os.Signal, 1)
	uninstall := installTerminationWipeHooks(true,
		func(sig os.Signal) error { reraised <- sig; return nil },
		func(int) { t.Error("exit called although the re-raise worked") },
		nil, syscall.SIGUSR1)
	defer uninstall()
	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatalf("raise SIGUSR1: %v", err)
	}
	select {
	case <-reraised:
	case <-time.After(10 * time.Second):
		t.Fatal("the handler did not go on to terminate the process after the wipe reported an error")
	}
	requireWipeProblemLogged(t, logged.String())
}

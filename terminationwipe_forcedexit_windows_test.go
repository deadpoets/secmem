//go:build windows

package secmem

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestInstallTerminationWipe_ExitsAfterCtrlBreak delivers a real console event
// to a child that uses the default installer: the handler must wipe, find that
// Windows has no signal to re-raise, and end the process with the status an
// uninstalled handler would have given.
//
// That status alone proves nothing, because it is also what the default
// disposition gives to a process that never installed anything. So the child
// holds a buffer with an overrun canary, and the parent requires the log line
// in which the wipe reports it.
//
// Ctrl-Break and work done outside init, for the reasons given at
// TestInstallTerminationWipeNoExit_RearmsAfterCtrlBreak.
func TestInstallTerminationWipe_ExitsAfterCtrlBreak(t *testing.T) {
	if os.Getenv("SECMEM_TERMWIPE_CHILD") == "1" {
		InstallTerminationWipe()
		newOverrunBuffer(t)
		_, _ = os.Stdout.WriteString("READY\n")
		time.Sleep(15 * time.Second)
		_, _ = os.Stderr.WriteString("child: still running after the console event\n")
		os.Exit(1)
	}

	cmd := exec.Command(os.Args[0], "-test.run", "^TestInstallTerminationWipe_ExitsAfterCtrlBreak$", "-test.v")
	cmd.Env = append(os.Environ(), "SECMEM_TERMWIPE_CHILD=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	// The child ends by itself after 15 seconds, so none of the reads hang.
	var out []byte
	for chunk := make([]byte, 256); !bytes.Contains(out, []byte("READY")); {
		n, err := stdout.Read(chunk)
		out = append(out, chunk[:n]...)
		if err != nil {
			_ = cmd.Wait()
			if reason, skipped := childSkipReason(out); skipped {
				t.Skipf("child: %s", reason)
			}
			t.Fatalf("child did not get ready: %v\nstdout:\n%s\nstderr:\n%s", err, out, stderr.String())
		}
	}
	if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(cmd.Process.Pid)); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Skipf("GenerateConsoleCtrlEvent: %v (no console attached)", err)
	}
	_, _ = io.Copy(io.Discard, stdout)

	const statusControlCExit uint32 = 0xC000013A
	var ee *exec.ExitError
	if err := cmd.Wait(); !errors.As(err, &ee) || uint32(ee.ExitCode()) != statusControlCExit {
		t.Errorf("child ended with %v, want STATUS_CONTROL_C_EXIT\nstderr:\n%s", err, stderr.String())
	}
	for _, want := range []string{
		ErrCanaryViolation.Error(), // the wipe ran
		"termination signal could not be re-raised; exiting after the wipe",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("child did not log %q; stderr:\n%s", want, stderr.String())
		}
	}
}

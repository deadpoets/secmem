//go:build unix

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/deadpoets/secmem"
)

// TestLogHardening: a system with nothing to apply is reported as not hardened,
// however HardenProcess says so, and never as hardened.
func TestLogHardening(t *testing.T) {
	unsupported := fmt.Errorf("not on this system: %w", errors.ErrUnsupported)
	for _, tc := range []struct {
		name  string
		level secmem.HardenLevel
		err   error
		want  string
	}{
		{"nothing, no error", secmem.HardenNone, nil, "process not hardened on this system"},
		{"nothing, unsupported", secmem.HardenNone, unsupported, "process not hardened on this system"},
		{"nothing, failed", secmem.HardenNone, errors.New("EPERM"), "process hardening incomplete"},
		{"part, unsupported", secmem.HardenNoDump, unsupported, "process hardening incomplete"},
		{"all", secmem.HardenNoDump | secmem.HardenNoNewPriv, nil, "process hardened"},
	} {
		var out bytes.Buffer
		logHardening(slog.New(slog.NewTextHandler(&out, nil)), tc.level, tc.err)
		if !strings.Contains(out.String(), `msg="`+tc.want+`"`) {
			t.Errorf("%s: logged %q, want the message %q", tc.name, out.String(), tc.want)
		}
	}
}

// agentChildEnv makes TestAgentChild run the agent.
const agentChildEnv = "SECMEM_AGENT_TEST_CHILD"

// TestAgentChild is the agent process that startAgentProcess starts.
func TestAgentChild(t *testing.T) {
	if os.Getenv(agentChildEnv) == "" {
		t.Skip("only runs as the child of another test")
	}
	if err := run("", false, slog.New(slog.NewTextHandler(os.Stderr, nil))); err != nil {
		fmt.Fprintln(os.Stderr, "agent:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// startAgentProcess runs the agent in a process of its own, through a shell that
// first runs setup, and returns once it listens. base is the directory its
// socket directory is made in.
func startAgentProcess(t *testing.T, setup string) (cmd *exec.Cmd, sock, base string) {
	t.Helper()
	needBuffers(t, 1)
	base = t.TempDir()
	cmd = exec.Command("/bin/sh", "-c", setup+` exec "$0" -test.run='^TestAgentChild$'`, os.Args[0]) //nolint:gosec // G204: this test binary
	cmd.Env = append(os.Environ(), agentChildEnv+"=1", "XDG_RUNTIME_DIR="+base)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	var log bytes.Buffer
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatalf("starting the agent: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("the agent's log:\n%s", log.String())
		}
	})
	lines := bufio.NewReader(out)
	for {
		line, err := lines.ReadString('\n')
		if err != nil {
			t.Fatalf("the agent ended before it listened: %v", err)
		}
		if rest, ok := strings.CutPrefix(line, "SSH_AUTH_SOCK="); ok {
			sock, _, _ = strings.Cut(rest, ";")
			go func() { _, _ = io.Copy(io.Discard, lines) }()
			return cmd, sock, base
		}
	}
}

// waitExit waits for the agent to end and checks it did so in an orderly way:
// status 0, and its socket directory removed.
func waitExit(t *testing.T, cmd *exec.Cmd, base string) {
	t.Helper()
	timer := time.AfterFunc(20*time.Second, func() { _ = cmd.Process.Kill() })
	defer timer.Stop()
	if err := cmd.Wait(); err != nil {
		t.Errorf("the agent ended with %v, want status 0", err)
	}
	if left, _ := filepath.Glob(filepath.Join(base, "*")); len(left) != 0 {
		t.Errorf("the agent left %v behind", left)
	}
}

// TestSignals_HangupEndsTheAgentInOrder: closing the terminal wipes the keys and
// cleans up, as Ctrl-C does.
func TestSignals_HangupEndsTheAgentInOrder(t *testing.T) {
	cmd, _, base := startAgentProcess(t, "")
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP: %v", err)
	}
	waitExit(t, cmd, base)
}

// TestSignals_IgnoredHangupStaysIgnored: under nohup the agent is meant to
// survive the terminal, and still ends in order on SIGTERM.
func TestSignals_IgnoredHangupStaysIgnored(t *testing.T) {
	cmd, sock, base := startAgentProcess(t, `trap "" HUP;`)
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("SIGHUP: %v", err)
	}
	time.Sleep(300 * time.Millisecond) // an agent that took the signal is gone by now
	if _, err := rawRequest(t, dialAgent(t, sock), requestIdentities, 5*time.Second); err != nil {
		t.Fatalf("after an ignored SIGHUP the agent does not answer: %v", err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM: %v", err)
	}
	waitExit(t, cmd, base)
}

//go:build linux

package httpauth

import (
	"bytes"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/deadpoets/secmem"
)

// urgBlocked asks the kernel whether the calling thread has SIGURG blocked. A
// Scrub window blocks it, on every build; ordinary Go code does not.
func urgBlocked(t *testing.T) bool {
	t.Helper()
	status, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		t.Skipf("cannot read /proc/thread-self/status: %v", err)
	}
	_, rest, ok := strings.Cut(string(status), "SigBlk:")
	if !ok {
		t.Fatal("no SigBlk line in /proc/thread-self/status")
	}
	mask, err := strconv.ParseUint(strings.Fields(rest)[0], 16, 64)
	if err != nil {
		t.Fatalf("SigBlk: %v", err)
	}
	return mask&(1<<(uint(syscall.SIGURG)-1)) != 0
}

// TestRoundTrip_BuildsTheValueInAScrubWindow asks, each time a scratch slice is
// made for the header value, whether the goroutine is inside a Scrub window;
// and that the request itself is sent outside one, as RoundTrip promises.
func TestRoundTrip_BuildsTheValueInAScrubWindow(t *testing.T) {
	if urgBlocked(t) {
		t.Fatal("SIGURG is blocked outside any window, so this test would prove nothing")
	}
	for _, tc := range []struct {
		name   string
		basic  bool
		slices int
	}{{"bearer", false, 1}, {"basic", true, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := secmem.NewBuffer(bytes.Clone([]byte("token")), secmem.WithInsecureFallback())
			if err != nil {
				if s := err.Error(); strings.Contains(s, "mlock: ") {
					t.Skipf("the OS refused to lock memory (raise RLIMIT_MEMLOCK or the working-set minimum): %v", err)
				}
				t.Fatalf("NewBuffer: %v", err)
			}
			defer func() { _ = tok.Destroy() }()
			base := &windowBase{t: t}
			var tr *Transport
			if tc.basic {
				tr, err = NewBasic("alice", tok, WithAnyHost(), WithBase(base))
			} else {
				tr, err = NewBearer(tok, WithAnyHost(), WithBase(base))
			}
			if err != nil {
				t.Fatalf("constructor: %v", err)
			}
			calls := 0
			tr.scratchHook = func([]byte) {
				calls++
				if !urgBlocked(t) {
					t.Error("SIGURG is not blocked: the header value is built outside a Scrub window")
				}
				if secmem.RuntimeSecretActive() && !inSecretDo() {
					t.Error("the header value is built outside runtime/secret.Do")
				}
			}
			req, err := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			_ = resp.Body.Close()
			if calls != tc.slices || base.calls != 1 {
				t.Errorf("%d scratch slices and %d requests, want %d and 1", calls, base.calls, tc.slices)
			}
		})
	}
}

// windowBase is a base transport that must not run inside a Scrub window.
type windowBase struct {
	t     *testing.T
	calls int
}

func (b *windowBase) RoundTrip(r *http.Request) (*http.Response, error) {
	b.calls++
	if urgBlocked(b.t) || inSecretDo() {
		b.t.Error("the request is sent inside the Scrub window")
	}
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
}

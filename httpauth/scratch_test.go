package httpauth

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/deadpoets/secmem"
)

// recordingBase is a base transport that keeps the header it was given.
type recordingBase struct{ auth string }

func (b *recordingBase) RoundTrip(r *http.Request) (*http.Response, error) {
	b.auth = r.Header.Get("Authorization")
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
}

// TestRoundTrip_WipesItsScratch keeps every slice a header value is assembled
// in, and requires each to be zero once RoundTrip has returned: on success,
// and when the token turns out shorter than it was measured, by which time
// part of it has been copied.
func TestRoundTrip_WipesItsScratch(t *testing.T) {
	secret := []byte("token-bytes-that-must-not-stay-behind")
	for _, tc := range []struct {
		name     string
		basic    bool
		truncate bool
		slices   int // how many scratch slices the path takes
	}{
		{"bearer", false, false, 1},
		{"basic", true, false, 2},
		{"bearer, token truncated meanwhile", false, true, 1},
		{"basic, token truncated meanwhile", true, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tok, err := secmem.NewBuffer(bytes.Clone(secret), secmem.WithInsecureFallback())
			if err != nil {
				if s := err.Error(); strings.Contains(s, "mlock: ") || strings.Contains(s, "VirtualLock: ") {
					t.Skipf("the OS refused to lock memory (raise RLIMIT_MEMLOCK or the working-set minimum): %v", err)
				}
				t.Fatalf("NewBuffer: %v", err)
			}
			defer func() { _ = tok.Destroy() }()
			base := &recordingBase{}
			var tr *Transport
			if tc.basic {
				tr, err = NewBasic("alice", tok, WithHosts("api.example.com"), WithBase(base))
			} else {
				tr, err = NewBearer(tok, WithHosts("api.example.com"), WithBase(base))
			}
			if err != nil {
				t.Fatalf("constructor: %v", err)
			}
			var kept [][]byte
			tr.scratchHook = func(b []byte) {
				kept = append(kept, b)
				if tc.truncate {
					if err := tok.Truncate(len(secret) - 4); err != nil {
						t.Errorf("Truncate: %v", err)
					}
				}
			}

			req, err := http.NewRequest(http.MethodGet, "https://api.example.com/", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := tr.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if tc.truncate {
				if err == nil || !strings.Contains(err.Error(), "changed length") {
					t.Fatalf("RoundTrip = %v, want the changed-length error", err)
				}
			} else if err != nil || base.auth == "" {
				t.Fatalf("RoundTrip = %v with header %q, want the credential sent", err, base.auth)
			}
			if len(kept) != tc.slices {
				t.Fatalf("saw %d scratch slices, want %d", len(kept), tc.slices)
			}
			for i, b := range kept {
				if len(bytes.Trim(b, "\x00")) != 0 {
					t.Errorf("scratch slice %d was not wiped: %q", i, b)
				}
			}
		})
	}
}

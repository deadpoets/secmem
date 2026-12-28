package httpauth_test

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync/atomic"
	"testing"
	"time"

	"github.com/deadpoets/secmem/httpauth"
)

// http.Client.CloseIdleConnections does nothing, and says nothing, for a
// transport without the method. The package tells people to call it, so it has to
// reach the base: the server must see its connection close.
func TestCloseIdleConnections_ThroughTheClient(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))

	var open atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc((&capture{}).handle))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed:
			open.Add(-1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	base := srv.Client().Transport.(*http.Transport).Clone()
	t.Cleanup(base.CloseIdleConnections)
	client := &http.Client{Transport: mustNew(t)(httpauth.NewBearer(tok,
		httpauth.WithHosts(hostOf(t, srv)), httpauth.WithBase(base)))}

	// The answer has no body, so the connection is idle once Get returns.
	resp, err := client.Get(srv.URL)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Get: %v", err)
	}
	_ = resp.Body.Close()
	if n := open.Load(); n != 1 {
		t.Fatalf("%d connections open after the request, want 1", n)
	}

	client.CloseIdleConnections()
	for deadline := time.Now().Add(10 * time.Second); open.Load() != 0; {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections still open after Client.CloseIdleConnections", open.Load())
		}
		time.Sleep(time.Millisecond)
	}
}

// idleBase counts the calls that reach it.
type idleBase struct {
	seenBase
	closed int
}

func (b *idleBase) CloseIdleConnections() { b.closed++ }

// Not parallel: it replaces http.DefaultTransport.
func TestCloseIdleConnections_WhichBase(t *testing.T) {
	tok := newToken(t, []byte("tok"))
	saved := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = saved })
	def := &idleBase{}
	http.DefaultTransport = def

	mustNew(t)(httpauth.NewBearer(tok, httpauth.WithAnyHost())).CloseIdleConnections()
	if def.closed != 1 {
		t.Errorf("without WithBase, http.DefaultTransport got %d calls, want 1", def.closed)
	}

	// A base without the method, and a nil Transport: nothing to call, and no
	// falling back to the default.
	mustNew(t)(httpauth.NewBearer(tok, httpauth.WithAnyHost(), httpauth.WithBase(&seenBase{}))).CloseIdleConnections()
	(*httpauth.Transport)(nil).CloseIdleConnections()
	if def.closed != 1 {
		t.Errorf("http.DefaultTransport got %d calls, want 1", def.closed)
	}
}

// The error for a refused request names the entry that would admit it. A zone and
// a name outside ASCII have to be spelled as an entry is read.
func TestHosts_SuggestedEntryAdmitsTheRequest(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	for _, host := range []string{
		"[fe80::1%25251]", // zone "251"
		"[fe80::1%25Ethernet%202]",
		"[fe80::1%25é%2C]",
		"[::1]", "bücher.example", "api.example.com",
	} {
		target := "https://" + host + ":8443/"
		err := do(t, mustNew(t)(httpauth.NewBearer(tok, httpauth.WithHosts(host), httpauth.WithBase(&seenBase{}))), target)
		if !errors.Is(err, httpauth.ErrHostMismatch) {
			t.Fatalf("err = %v, want ErrHostMismatch", err)
		}
		m := regexp.MustCompile(`add WithHosts\("([^"]*)"\)`).FindStringSubmatch(err.Error())
		if m == nil {
			t.Fatalf("no entry suggested: %v", err)
		}
		base := &seenBase{}
		if err := do(t, mustNew(t)(httpauth.NewBearer(tok, httpauth.WithHosts(m[1]), httpauth.WithBase(base))), target); err != nil || base.auth != "Bearer tok" {
			t.Errorf("the suggested entry %q does not admit the request: err = %v, header %q", m[1], err, base.auth)
		}
	}
}

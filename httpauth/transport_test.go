package httpauth_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/deadpoets/secmem"
	"github.com/deadpoets/secmem/httpauth"
)

// newToken copies raw into a SecureBuffer. raw is left intact for the test to
// compare against (NewBuffer wipes its input). An allocation failure is an
// environment condition — an mlock refusal — not a test failure, so it skips.
func newToken(t *testing.T, raw []byte) *secmem.SecureBuffer {
	t.Helper()
	in := bytes.Clone(raw)
	tok, err := secmem.NewBuffer(in)
	if err != nil {
		t.Skipf("secmem.NewBuffer: %v (an mlock refusal is an environment condition)", err)
	}
	t.Cleanup(func() { _ = tok.Destroy() })
	return tok
}

// mustNew returns a function that unwraps a constructor's result, failing
// the test on an error: mustNew(t)(httpauth.NewBearer(...)).
func mustNew(t *testing.T) func(*httpauth.Transport, error) *httpauth.Transport {
	t.Helper()
	return func(tr *httpauth.Transport, err error) *httpauth.Transport {
		t.Helper()
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("constructor: %v", err)
		}
		if tr == nil {
			t.Fatal("constructor returned a nil *Transport and no error")
		}
		return tr
	}
}

// capture records what a test server saw: the header of every request, in
// arrival order, plus the Basic credentials of the last one.
type capture struct {
	mu      sync.Mutex
	headers []http.Header
	user    string
	pass    string
	basicOK bool
}

func (c *capture) handle(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.headers = append(c.headers, r.Header.Clone())
	c.user, c.pass, c.basicOK = r.BasicAuth()
	w.WriteHeader(http.StatusNoContent)
}

func (c *capture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.headers)
}

func (c *capture) last() http.Header {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.headers) == 0 {
		return nil
	}
	return c.headers[len(c.headers)-1]
}

// newServer starts an httptest server whose every request lands in the
// returned capture. hostOf returns the value req.URL.Host will carry.
func newServer(t *testing.T) (*httptest.Server, *capture) {
	t.Helper()
	c := &capture{}
	srv := httptest.NewTLSServer(http.HandlerFunc(c.handle))
	t.Cleanup(srv.Close)
	return srv, c
}

func hostOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("url.Parse(%q): %v", srv.URL, err)
	}
	return u.Host
}

// anyName is srv's base transport with every host name resolved to this
// machine, and withName is srv's URL under such a name. The test servers all
// listen on 127.0.0.1, and one listed port of a host makes the others an
// error, so a test that needs an unlisted host needs a second name.
func anyName(srv *httptest.Server) *http.Transport {
	base := srv.Client().Transport.(*http.Transport).Clone()
	base.TLSClientConfig.ServerName = "example.com" // what the test certificate is for
	base.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return new(net.Dialer).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	return base
}

func withName(srv *httptest.Server, name string) string {
	return strings.Replace(srv.URL, "127.0.0.1", name, 1)
}

// do performs one GET through tr and closes the body. Tests that need the
// response itself call RoundTrip directly.
func do(t *testing.T, tr http.RoundTripper, target string) error {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	return err
}

func TestBearer_HeaderArrivesVerbatim(t *testing.T) {
	t.Parallel()
	// A byte >= 0x80 is obs-text, which net/http accepts in a field value;
	// a control byte (NUL, CR, LF) is refused by net/http itself before any
	// bytes hit the wire, so it is not something this package needs to handle.
	raw := []byte("tok-3n_with-a-\xff-byte")
	tok := newToken(t, raw)
	srv, c := newServer(t)

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	if err := do(t, tr, srv.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip: %v", err)
	}
	got := c.last().Get("Authorization")
	want := "Bearer " + string(raw)
	if got != want {
		t.Fatalf("Authorization = %q, want %q", got, want)
	}
}

func TestNewHeader_CustomHeaderEmptyPrefix(t *testing.T) {
	t.Parallel()
	raw := []byte("api-key-0123456789")
	tok := newToken(t, raw)
	srv, c := newServer(t)

	tr := mustNew(t)(httpauth.NewHeader("X-API-Key", "", tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	if err := do(t, tr, srv.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip: %v", err)
	}
	h := c.last()
	if got := h.Get("X-API-Key"); got != string(raw) {
		t.Fatalf("X-API-Key = %q, want %q", got, raw)
	}
	if got := h.Get("Authorization"); got != "" {
		t.Fatalf("Authorization should be unset, got %q", got)
	}
}

// A key stored under another spelling is replaced as well: net/http would send
// both.
func TestRoundTrip_ReplacesAnySpellingOfTheHeader(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv, c := newServer(t)
	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	lower := "authorization" // a variable, or staticcheck reports the spelling
	req.Header[lower] = []string{"Bearer stale"}
	req.Header["AUTHORIZATION"] = []string{"Bearer staler"}
	req.Header["x-other"] = []string{"kept"}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if got := c.last().Values("Authorization"); len(got) != 1 || got[0] != "Bearer tok" {
		t.Errorf("the server received Authorization %q, want only the credential", got)
	}
	if got := c.last().Get("X-Other"); got != "kept" {
		t.Errorf("another header was changed: X-Other = %q", got)
	}
	if got := req.Header[lower]; len(got) != 1 || got[0] != "Bearer stale" {
		t.Errorf("the caller's request was changed: %q", got)
	}
}

func TestNewHeader_EmptyHeaderDefaultsToAuthorization(t *testing.T) {
	t.Parallel()
	raw := []byte("tok")
	tok := newToken(t, raw)
	srv, c := newServer(t)

	tr := mustNew(t)(httpauth.NewHeader("", "Token ", tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	if err := do(t, tr, srv.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := c.last().Get("Authorization"); got != "Token tok" {
		t.Fatalf("Authorization = %q, want %q", got, "Token tok")
	}
}

func TestBasic_ServerDecodesUserAndPassword(t *testing.T) {
	t.Parallel()
	// A colon inside the password and non-ASCII bytes, including one that is
	// not valid UTF-8: BasicAuth splits at the FIRST colon and hands the rest
	// back as raw bytes in a string, so both must survive intact.
	raw := []byte("p:a:ss wörd\xff")
	tok := newToken(t, raw)
	srv, c := newServer(t)

	tr := mustNew(t)(httpauth.NewBasic("alice", tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	if err := do(t, tr, srv.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip: %v", err)
	}
	c.mu.Lock()
	user, pass, ok := c.user, c.pass, c.basicOK
	c.mu.Unlock()
	if !ok {
		t.Fatalf("server's BasicAuth() rejected the header %q", c.last().Get("Authorization"))
	}
	if user != "alice" {
		t.Errorf("username = %q, want %q", user, "alice")
	}
	if !bytes.Equal([]byte(pass), raw) {
		t.Errorf("password = %q, want %q", pass, raw)
	}
	if !strings.HasPrefix(c.last().Get("Authorization"), "Basic ") {
		t.Errorf("Authorization = %q, want a Basic scheme", c.last().Get("Authorization"))
	}
}

// A username containing ':' cannot be sent correctly under RFC 7617, so
// NewBasic refuses it before any Transport exists to send it.
func TestBasic_UsernameWithColonIsRefusedAtConstruction(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("pw"))
	tr, err := httpauth.NewBasic("a:b", tok, httpauth.WithHosts("api.example.com"))
	if !errors.Is(err, httpauth.ErrBasicUsername) {
		skipIfLockRefused(t, err)
		t.Fatalf("err = %v, want ErrBasicUsername", err)
	}
	if tr != nil {
		t.Fatalf("NewBasic returned a Transport alongside the error")
	}
}

func TestNewHeaderWithBasicPrefix_IsPlainHeaderNotBase64(t *testing.T) {
	t.Parallel()
	raw := []byte("already-encoded")
	tok := newToken(t, raw)
	srv, c := newServer(t)

	tr := mustNew(t)(httpauth.NewHeader("", "Basic ", tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	if err := do(t, tr, srv.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := c.last().Get("Authorization"); got != "Basic already-encoded" {
		t.Fatalf("Authorization = %q, want the prefix set verbatim with no encoding", got)
	}
}

// TestRoundTrip_CallerRequestUntouchedAndResponseRequestScrubbed: the
// credential goes out on a clone, and neither the caller's request nor the
// response — whose Request field is the caller's request again — holds it
// afterwards.
func TestRoundTrip_CallerRequestUntouchedAndResponseRequestScrubbed(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv, c := newServer(t)

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	req, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Keep", "1")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip: %v", err)
	}
	_ = resp.Body.Close()

	if got := c.last().Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("server saw Authorization = %q, want %q", got, "Bearer tok")
	}
	if _, present := req.Header["Authorization"]; present {
		t.Errorf("caller's request was mutated: Authorization = %q", req.Header.Get("Authorization"))
	}
	if resp.Request == nil {
		t.Fatal("response has no Request")
	}
	if resp.Request != req {
		t.Error("response.Request is not the caller's request; the clone that carried the credential is still reachable from the response")
	}
	if _, present := resp.Request.Header["Authorization"]; present {
		t.Errorf("response.Request still carries Authorization = %q", resp.Request.Header.Get("Authorization"))
	}
	if got := resp.Request.Header.Get("X-Keep"); got != "1" {
		t.Errorf("unrelated header lost: X-Keep = %q", got)
	}
}

// errBase captures the request it is handed, records whether the header was
// present at that moment, and fails the round trip.
type errBase struct {
	header  string
	seen    string
	present bool
	req     *http.Request
}

var errBaseFailed = errors.New("base failed")

func (b *errBase) RoundTrip(req *http.Request) (*http.Response, error) {
	b.req = req
	b.seen = req.Header.Get(b.header)
	_, b.present = req.Header[http.CanonicalHeaderKey(b.header)]
	return nil, errBaseFailed
}

// TestRoundTrip_CloneIsNotModifiedAfterBaseReturns: Base may still be reading
// the request it was handed after it returns, so the clone must be exactly as
// Base received it — on the error path too, where nothing else could tell.
func TestRoundTrip_CloneIsNotModifiedAfterBaseReturns(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	base := &errBase{header: "Authorization"}

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(base), httpauth.WithAnyHost()))
	err := do(t, tr, "https://example.invalid/")
	if !errors.Is(err, errBaseFailed) {
		skipIfLockRefused(t, err)
		t.Fatalf("err = %v, want the base's error", err)
	}
	if !base.present || base.seen != "Bearer tok" {
		t.Fatalf("base saw Authorization = %q (present=%v), want %q", base.seen, base.present, "Bearer tok")
	}
	if got := base.req.Header.Get("Authorization"); got != "Bearer tok" {
		t.Errorf("the request Base holds was modified after it returned: Authorization = %q", got)
	}
}

func TestDestroyedToken_ErrDestroyedAndNoRequest(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv, c := newServer(t)
	if err := tok.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	err := do(t, tr, srv.URL)
	if !errors.Is(err, secmem.ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Fatalf("err = %v, want errors.Is(err, secmem.ErrDestroyed)", err)
	}
	if n := c.count(); n != 0 {
		t.Fatalf("%d request(s) reached the server, want 0", n)
	}
}

func TestDestroyedToken_BasicAlsoReportsErrDestroyed(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("pw"))
	srv, c := newServer(t)
	if err := tok.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}

	tr := mustNew(t)(httpauth.NewBasic("alice", tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	err := do(t, tr, srv.URL)
	if !errors.Is(err, secmem.ErrDestroyed) {
		skipIfLockRefused(t, err)
		t.Fatalf("err = %v, want errors.Is(err, secmem.ErrDestroyed)", err)
	}
	if n := c.count(); n != 0 {
		t.Fatalf("%d request(s) reached the server, want 0", n)
	}
}

func TestSealedToken_ErrSealedThenWorksAfterUnseal(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv, c := newServer(t)
	if err := tok.Seal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Seal: %v", err)
	}

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
	err := do(t, tr, srv.URL)
	if !errors.Is(err, secmem.ErrSealed) {
		skipIfLockRefused(t, err)
		t.Fatalf("err = %v, want errors.Is(err, secmem.ErrSealed)", err)
	}
	if n := c.count(); n != 0 {
		t.Fatalf("%d request(s) reached the server while sealed, want 0", n)
	}

	if err := tok.Unseal(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Unseal: %v", err)
	}
	if err := do(t, tr, srv.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip after Unseal: %v", err)
	}
	if got := c.last().Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("Authorization after Unseal = %q, want %q", got, "Bearer tok")
	}
}

// A live Token truncated to nothing is refused with a plain "token is empty"
// error — not CopyOut's offset-out-of-range error, and not a state sentinel
// it is not in — and nothing is sent.
func TestEmptyToken_RefusedAsEmpty(t *testing.T) {
	t.Parallel()
	for _, basic := range []bool{false, true} {
		tok := newToken(t, []byte("tok"))
		if err := tok.Truncate(0); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("Truncate(0): %v", err)
		}
		srv, c := newServer(t)
		var tr *httpauth.Transport
		if basic {
			tr = mustNew(t)(httpauth.NewBasic("alice", tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
		} else {
			tr = mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))
		}
		err := do(t, tr, srv.URL)
		if err == nil || !strings.Contains(err.Error(), "token is empty") {
			skipIfLockRefused(t, err)
			t.Fatalf("basic=%v: err = %v, want a \"token is empty\" error", basic, err)
		}
		if strings.Contains(err.Error(), "out of range") ||
			errors.Is(err, secmem.ErrDestroyed) || errors.Is(err, secmem.ErrSealed) {
			skipIfLockRefused(t, err)
			t.Fatalf("basic=%v: err = %v, want only \"token is empty\"", basic, err)
		}
		if n := c.count(); n != 0 {
			t.Fatalf("basic=%v: %d request(s) reached the server, want 0", basic, n)
		}
	}
}

// A Secret's token gets here through Buffer. That of the zero Secret, a field
// nobody filled in, is refused like a destroyed token.
func TestSecretBuffer_AsToken(t *testing.T) {
	t.Parallel()
	srv, c := newServer(t)
	sec, err := secmem.NewSecret([]byte("tok"))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewSecret: %v", err)
	}
	defer func() { _ = sec.Destroy() }()
	opts := []httpauth.Option{httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()}

	if err := do(t, mustNew(t)(httpauth.NewBearer(sec.Buffer(), opts...)), srv.URL); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := c.last().Get("Authorization"); got != "Bearer tok" {
		t.Errorf("Authorization = %q, want %q", got, "Bearer tok")
	}
	if err := do(t, mustNew(t)(httpauth.NewBearer((secmem.Secret{}).Buffer(), opts...)), srv.URL); !errors.Is(err, secmem.ErrDestroyed) {
		t.Errorf("zero Secret: err = %v, want ErrDestroyed", err)
	}
	if c.count() != 1 {
		t.Errorf("the server got %d requests, want 1", c.count())
	}
}

// TestZeroTransport_ErrNoToken: the zero value has no token and no host
// decision. It must refuse, not forward every request unauthenticated.
func TestZeroTransport_ErrNoToken(t *testing.T) {
	t.Parallel()
	srv, c := newServer(t)
	var tr httpauth.Transport
	err := do(t, &tr, srv.URL)
	if !errors.Is(err, httpauth.ErrNoToken) {
		skipIfLockRefused(t, err)
		t.Fatalf("err = %v, want ErrNoToken", err)
	}
	if n := c.count(); n != 0 {
		t.Fatalf("%d request(s) reached the server, want 0", n)
	}
}

func TestHosts_OnlyListedHostGetsHeader(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv1, c1 := newServer(t)
	srv2, c2 := newServer(t)

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(anyName(srv1)), httpauth.WithHosts(hostOf(t, srv1))))
	if err := do(t, tr, srv1.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip to listed host: %v", err)
	}
	if err := do(t, tr, withName(srv2, "other.example")); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip to unlisted host: %v", err)
	}
	if got := c1.last().Get("Authorization"); got != "Bearer tok" {
		t.Errorf("listed host saw Authorization = %q, want %q", got, "Bearer tok")
	}
	if c2.count() != 1 {
		t.Fatalf("unlisted host received %d request(s), want 1 (forwarded unchanged)", c2.count())
	}
	if got := c2.last().Get("Authorization"); got != "" {
		t.Errorf("unlisted host saw Authorization = %q, want none", got)
	}
}

func TestHosts_ExcludedRequestDoesNotTouchToken(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv, c := newServer(t)
	if err := tok.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}

	// A destroyed token would fail the request if it were read at all.
	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithHosts("other.example.invalid")))
	if err := do(t, tr, srv.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip to an excluded host read the token: %v", err)
	}
	if c.count() != 1 {
		t.Fatalf("server received %d request(s), want 1", c.count())
	}
}

func TestHosts_MatchIsCaseInsensitive(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv, c := newPlainServer(t)

	// httptest binds a numeric address, so upper-case the hostname the
	// request will use instead and keep the filter as written.
	host := hostOf(t, srv)
	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithHosts("LOCALHOST:"+portOf(t, host)), httpauth.WithInsecureHTTP()))
	target := "http://localhost:" + portOf(t, host)
	if err := do(t, tr, target); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip: %v", err)
	}
	if got := c.last().Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("Authorization = %q, want %q (case-insensitive host match)", got, "Bearer tok")
	}
}

func portOf(t *testing.T, host string) string {
	t.Helper()
	i := strings.LastIndex(host, ":")
	if i < 0 {
		t.Fatalf("host %q has no port", host)
	}
	return host[i+1:]
}

func TestHosts_PortIsPartOfTheMatch(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv, c := newServer(t)

	// The bare host name means port 443, which is not where the server is. The
	// request must fail, not go out without the credential.
	host := hostOf(t, srv)
	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithHosts(strings.TrimSuffix(host, ":"+portOf(t, host)))))
	err := do(t, tr, srv.URL)
	if !errors.Is(err, httpauth.ErrHostMismatch) {
		t.Fatalf("RoundTrip = %v, want ErrHostMismatch: the filter entry lacks the port", err)
	}
	if c.count() != 0 {
		t.Fatalf("the refused request reached the server, with Authorization %q", c.last().Get("Authorization"))
	}

	// The entry that the error suggests is the one that works.
	_, rest, _ := strings.Cut(err.Error(), `add WithHosts("`)
	entry, _, _ := strings.Cut(rest, `"`)
	tr = mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithHosts(entry)))
	if err := do(t, tr, srv.URL); err != nil {
		t.Fatalf("with the suggested entry %q: %v", entry, err)
	}
	if got := c.last().Get("Authorization"); got != "Bearer tok" {
		t.Errorf("with the suggested entry %q: Authorization = %q", entry, got)
	}
}

// redirectServer 302s every request to target.
func redirectServer(t *testing.T, target string) (*httptest.Server, *capture) {
	t.Helper()
	c := &capture{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.headers = append(c.headers, r.Header.Clone())
		c.mu.Unlock()
		http.Redirect(w, r, target, http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	return srv, c
}

func TestRedirect_HostsKeepsHeaderOffTheSecondHost(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv2, c2 := newServer(t)
	srv1, c1 := redirectServer(t, withName(srv2, "other.example")+"/target")

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(anyName(srv1)), httpauth.WithHosts(hostOf(t, srv1))))
	client := &http.Client{Transport: tr}
	resp, err := client.Get(srv1.URL)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("client.Get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d: the redirect was not followed", resp.StatusCode, http.StatusNoContent)
	}
	if got := c1.last().Get("Authorization"); got != "Bearer tok" {
		t.Errorf("first host saw Authorization = %q, want %q", got, "Bearer tok")
	}
	if got := c2.last().Get("Authorization"); got != "" {
		t.Errorf("second host saw Authorization = %q, want none", got)
	}
}

// A redirect to another port of the listed host is a different server, which
// must not get the credential. It is refused, because the same request made
// directly would be.
func TestRedirect_ToAnotherPortOfTheHostIsRefused(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv2, c2 := newServer(t)
	srv1, c1 := redirectServer(t, srv2.URL+"/target")

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv1.Client().Transport), httpauth.WithHosts(hostOf(t, srv1))))
	resp, err := (&http.Client{Transport: tr}).Get(srv1.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, httpauth.ErrHostMismatch) {
		t.Errorf("client.Get = %v, want ErrHostMismatch", err)
	}
	if got := c1.last().Get("Authorization"); got != "Bearer tok" {
		t.Errorf("the listed server saw Authorization = %q, want %q", got, "Bearer tok")
	}
	if n := c2.count(); n != 0 {
		t.Errorf("the other port received %d request(s), want 0", n)
	}
}

// With WithAnyHost the credential follows a redirect to another host. This
// is the documented footgun, asserted so that the documentation stays true:
// http.Client drops Authorization from the request it was given, but this
// transport sits below the Client and injects on every hop it is handed.
func TestRedirect_AnyHostLeaksHeaderToSecondHost_DocumentedFootgun(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv2, c2 := newServer(t)
	srv1, c1 := redirectServer(t, srv2.URL+"/target")

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv1.Client().Transport), httpauth.WithAnyHost()))
	client := &http.Client{Transport: tr}
	resp, err := client.Get(srv1.URL)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("client.Get: %v", err)
	}
	_ = resp.Body.Close()
	if got := c1.last().Get("Authorization"); got != "Bearer tok" {
		t.Errorf("first host saw Authorization = %q, want %q", got, "Bearer tok")
	}
	if got := c2.last().Get("Authorization"); got != "Bearer tok" {
		t.Errorf("second host saw Authorization = %q; the documented behaviour is that it receives %q", got, "Bearer tok")
	}
}

func TestBaseNil_UsesDefaultTransport(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	srv, c := newPlainServer(t)

	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithAnyHost(), httpauth.WithInsecureHTTP()))
	if err := do(t, tr, srv.URL); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("RoundTrip via http.DefaultTransport: %v", err)
	}
	if got := c.last().Get("Authorization"); got != "Bearer tok" {
		t.Fatalf("Authorization = %q, want %q", got, "Bearer tok")
	}
}

func TestNilRequest_Error(t *testing.T) {
	t.Parallel()
	tok := newToken(t, []byte("tok"))
	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithAnyHost()))
	resp, err := tr.RoundTrip(nil)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, httpauth.ErrNilRequest) {
		skipIfLockRefused(t, err)
		t.Fatalf("err = %v, want ErrNilRequest", err)
	}
}

func TestNilTransport_Error(t *testing.T) {
	t.Parallel()
	var tr *httpauth.Transport
	req, err := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := tr.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("nil *Transport RoundTrip returned no error")
	}
}

func TestRoundTrip_ConcurrentUse(t *testing.T) {
	t.Parallel()
	raw := []byte("concurrent-token")
	tok := newToken(t, raw)
	srv, c := newServer(t)
	tr := mustNew(t)(httpauth.NewBearer(tok, httpauth.WithBase(srv.Client().Transport), httpauth.WithAnyHost()))

	const n = 16
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := do(t, tr, srv.URL); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("RoundTrip: %v", err)
	}
	if c.count() != n {
		t.Fatalf("server received %d request(s), want %d", c.count(), n)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, h := range c.headers {
		if got := h.Get("Authorization"); got != "Bearer "+string(raw) {
			t.Errorf("request %d: Authorization = %q", i, got)
		}
	}
}

// closeTracker is a request body that records whether it was closed.
type closeTracker struct {
	*strings.Reader
	closed bool
}

func (c *closeTracker) Close() error {
	c.closed = true
	return nil
}

// TestRoundTrip_ClosesTheBodyWhenItRefuses: a RoundTripper must close the
// request body on every path, errors included; http.Client relies on it, and
// a pipe or file body is otherwise left open when the request is never sent.
func TestRoundTrip_ClosesTheBodyWhenItRefuses(t *testing.T) {
	t.Parallel()
	live := newToken(t, []byte("tok"))
	destroyed := newToken(t, []byte("tok"))
	if err := destroyed.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}
	base := &errBase{header: "Authorization"}
	var nilTransport *httpauth.Transport
	var zeroTransport httpauth.Transport
	cases := []struct {
		name   string
		tr     http.RoundTripper
		target string
		want   error
	}{
		{"cleartext refused", mustNew(t)(httpauth.NewBearer(live, httpauth.WithBase(base), httpauth.WithAnyHost())), "http://example.invalid/", httpauth.ErrInsecureScheme},
		{"https entry refuses http", mustNew(t)(httpauth.NewBearer(live, httpauth.WithBase(base), httpauth.WithHosts("https://example.invalid"))), "http://example.invalid/", httpauth.ErrInsecureScheme},
		{"another port", mustNew(t)(httpauth.NewBearer(live, httpauth.WithBase(base), httpauth.WithHosts("example.invalid"))), "https://example.invalid:8443/", httpauth.ErrHostMismatch},
		{"zero transport", &zeroTransport, "https://example.invalid/", httpauth.ErrNoToken},
		{"destroyed token", mustNew(t)(httpauth.NewBearer(destroyed, httpauth.WithBase(base), httpauth.WithAnyHost())), "https://example.invalid/", secmem.ErrDestroyed},
		{"nil transport", nilTransport, "https://example.invalid/", nil},
	}
	for _, c := range cases {
		body := &closeTracker{Reader: strings.NewReader("payload")}
		req, err := http.NewRequest(http.MethodPost, c.target, body)
		if err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := c.tr.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			skipIfLockRefused(t, err)
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
		if !body.closed {
			t.Errorf("%s: the request body was not closed", c.name)
		}
	}
	if base.req != nil {
		t.Errorf("a refused request reached Base")
	}
}

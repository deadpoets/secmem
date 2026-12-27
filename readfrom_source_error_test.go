package secmem

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/iotest"
)

var errInjected = errors.New("injected")

// readStep is one Read result of a scriptedReader.
type readStep struct {
	data  string
	err   error
	count int // reported instead of len(data) when not zero
}

// scriptedReader returns its steps in turn and repeats the last one.
type scriptedReader []readStep

func (s *scriptedReader) Read(p []byte) (int, error) {
	step := (*s)[0]
	if len(*s) > 1 {
		*s = (*s)[1:]
	}
	n := copy(p, step.data)
	if step.count != 0 {
		n = step.count
	}
	return n, step.err
}

const readFromOld = "previous secret!" // 16 bytes

func newReadFromBuffer(t *testing.T) *SecureBuffer {
	t.Helper()
	buf, err := NewBuffer([]byte(readFromOld), WithInsecureFallback())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	t.Cleanup(func() { _ = buf.Destroy() })
	return buf
}

func requireContents(t *testing.T, buf *SecureBuffer, want string) {
	t.Helper()
	if err := buf.WithBytes(func(b []byte) {
		if string(b) != want { //nolint:secmem-lint // a test fixture, not a secret
			t.Errorf("the buffer holds %q, want %q", b, want) //nolint:secmem-lint // a test fixture, not a secret
		}
	}); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("WithBytes: %v", err)
	}
}

// TestReadFrom_SourceErrors is the difference between a source that ended and
// one that failed. ReadFrom used io.ReadFull, which has one value for "ended
// early", io.ErrUnexpectedEOF, and it took that value for a clean end even when
// the source itself returned it: a secret cut short by a dropped connection
// was stored and reported as a success.
func TestReadFrom_SourceErrors(t *testing.T) {
	wrappedEOF := fmt.Errorf("source: %w", io.EOF)
	for _, tc := range []struct {
		name  string
		steps scriptedReader
		n     int64
		err   error // nil: the read succeeds and stores
		want  string
	}{
		{"ends early", scriptedReader{{data: "abc"}, {err: io.EOF}}, 3, nil, "abcvious secret!"},
		{"ends early, EOF with the data", scriptedReader{{data: "abc", err: io.EOF}}, 3, nil, "abcvious secret!"},
		{"is empty", scriptedReader{{err: io.EOF}}, 0, nil, readFromOld},
		{"fills the buffer", scriptedReader{{data: "0123456789"}, {data: "abcdef"}, {err: errInjected}}, 16, nil, "0123456789abcdef"},
		{"fills the buffer, EOF with the data", scriptedReader{{data: "0123456789abcdef", err: io.EOF}}, 16, nil, "0123456789abcdef"},
		{"pauses", scriptedReader{{data: "abc"}, {}, {}, {data: "def", err: io.EOF}}, 6, nil, "abcdefus secret!"},

		{"was cut off", scriptedReader{{data: "abc"}, {err: io.ErrUnexpectedEOF}}, 3, io.ErrUnexpectedEOF, readFromOld},
		{"was cut off, with the data", scriptedReader{{data: "abc", err: io.ErrUnexpectedEOF}}, 3, io.ErrUnexpectedEOF, readFromOld},
		{"was cut off before anything", scriptedReader{{err: io.ErrUnexpectedEOF}}, 0, io.ErrUnexpectedEOF, readFromOld},
		{"fails", scriptedReader{{data: "abc"}, {err: errInjected}}, 3, errInjected, readFromOld},
		{"fails with the last bytes", scriptedReader{{data: "0123456789abcdef", err: errInjected}}, 16, errInjected, readFromOld},
		{"fails with an error wrapping EOF", scriptedReader{{data: "abc"}, {err: wrappedEOF}}, 3, wrappedEOF, readFromOld},
		{"never progresses", scriptedReader{{data: "abc"}, {}}, 3, io.ErrNoProgress, readFromOld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			steps := append(scriptedReader{}, tc.steps...)
			buf := newReadFromBuffer(t)
			n, err := buf.ReadFrom(&steps)
			if n != tc.n || !errors.Is(err, tc.err) || (tc.err == nil && err != nil) {
				skipIfLockRefused(t, err)
				t.Errorf("ReadFrom = (%d, %v), want (%d, %v)", n, err, tc.n, tc.err)
			}
			requireContents(t, buf, tc.want)

			steps = append(scriptedReader{}, tc.steps...)
			got, err := NewBufferFromReader(&steps, len(readFromOld), WithInsecureFallback())
			switch {
			case tc.err != nil || tc.n == 0:
				wantErr := tc.err
				if wantErr == nil {
					wantErr = io.EOF // the constructor refuses an empty source
				}
				if got != nil || !errors.Is(err, wantErr) {
					skipIfLockRefused(t, err)
					t.Errorf("NewBufferFromReader = (buffer: %v, %v), want (none, %v)", got != nil, err, wantErr)
				}
			case err != nil:
				skipIfLockRefused(t, err)
				t.Errorf("NewBufferFromReader: %v", err)
			case int64(got.Len()) != tc.n:
				t.Errorf("NewBufferFromReader read %d bytes, want %d", got.Len(), tc.n)
			}
			_ = got.Destroy()
		})
	}
}

// A count outside the slice breaks io.Reader's contract. Believed, it would
// index out of range or report bytes that were never read.
func TestReadFrom_InvalidCount(t *testing.T) {
	for _, count := range []int{-1, len(readFromOld) + 1} {
		buf := newReadFromBuffer(t)
		if n, err := buf.ReadFrom(&scriptedReader{{count: count}}); n != 0 || err == nil {
			t.Errorf("ReadFrom with a reader that reports %d bytes = (%d, %v), want (0, an error)", count, n, err)
		}
		requireContents(t, buf, readFromOld)
	}
}

// Any split of the same bytes gives the same result.
func TestReadFrom_AnyChunking(t *testing.T) {
	const want = "0123456789abcdef"
	for name, wrap := range map[string]func(io.Reader) io.Reader{
		"one byte":      iotest.OneByteReader,
		"half":          iotest.HalfReader,
		"data with EOF": iotest.DataErrReader,
	} {
		buf := newReadFromBuffer(t)
		if n, err := buf.ReadFrom(wrap(bytes.NewReader([]byte(want)))); n != 16 || err != nil {
			t.Errorf("%s: ReadFrom = (%d, %v), want (16, nil)", name, n, err)
		}
		requireContents(t, buf, want)
	}
}

type panickingReader struct{}

func (panickingReader) Read([]byte) (int, error) { panic(errInjected) }

// A panic in the reader passes through, and leaves neither a changed buffer
// nor, from the constructor, one that nobody can destroy.
func TestReadFrom_ReaderPanics(t *testing.T) {
	r := panickingReader{}
	buf := newReadFromBuffer(t)
	panicked := func(fn func()) (v any) {
		defer func() { v = recover() }()
		fn()
		return nil
	}
	if v := panicked(func() { _, _ = buf.ReadFrom(r) }); v != any(errInjected) {
		t.Errorf("ReadFrom swallowed or replaced the reader's panic: %v", v)
	}
	requireContents(t, buf, readFromOld)

	before := janitorRegionCount()
	if v := panicked(func() { _, _ = NewBufferFromReader(r, 16, WithInsecureFallback()) }); v != any(errInjected) {
		t.Errorf("NewBufferFromReader swallowed or replaced the reader's panic: %v", v)
	}
	if after := janitorRegionCount(); after != before {
		t.Errorf("%d buffers are registered after the panic, want %d", after, before)
	}
}

// TestReadFrom_TruncatedHTTPBody is the case that matters: a token or key
// fetched over HTTP, and a connection that drops after part of the body.
func TestReadFrom_TruncatedHTTPBody(t *testing.T) {
	const announced, sent = 32, "0123456789"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(announced))
		_, _ = io.WriteString(w, sent)
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler) // drops the connection
	}))
	defer srv.Close()
	get := func() io.ReadCloser {
		resp, err := srv.Client().Get(srv.URL)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		return resp.Body
	}

	body := get()
	defer func() { _ = body.Close() }()
	got, err := NewBufferFromReader(body, announced, WithInsecureFallback())
	if err == nil {
		t.Errorf("NewBufferFromReader returned a %d-byte secret and no error for a body cut off after %d of %d bytes", got.Len(), len(sent), announced)
	}
	skipIfLockRefused(t, err)
	if got != nil {
		_ = got.Destroy()
	}

	body2 := get()
	defer func() { _ = body2.Close() }()
	buf := newReadFromBuffer(t)
	// 16 bytes of buffer, 10 sent: the drop happens before the buffer is full.
	if n, err := buf.ReadFrom(body2); err == nil {
		t.Errorf("ReadFrom = (%d, nil) for a body cut off after %d of %d bytes", n, len(sent), announced)
	}
	requireContents(t, buf, readFromOld)
}

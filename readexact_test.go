package secmem

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// scratchReader keeps every slice it was handed, as a reader that breaks
// io.Reader's rules would, so a test can look at the scratch copy afterwards.
type scratchReader struct {
	r    io.Reader
	seen [][]byte
}

func (k *scratchReader) Read(p []byte) (int, error) {
	k.seen = append(k.seen, p)
	return k.r.Read(p)
}

// requireScratchWiped fails unless a scratch slice of want bytes was handed to
// the reader and every slice it was handed is zero now.
func (k *scratchReader) requireScratchWiped(t *testing.T, want int) {
	t.Helper()
	if len(k.seen) == 0 || len(k.seen[0]) != want {
		t.Fatalf("the reader was not handed a scratch slice of %d bytes", want)
	}
	for i, p := range k.seen {
		if !bytes.Equal(p, make([]byte, len(p))) {
			t.Errorf("read %d: the scratch copy was not wiped: %q", i, p)
		}
	}
}

func TestNewBufferFromReaderExact(t *testing.T) {
	const want = "0123456789abcdef"
	const size = len(want)
	wrappedEOF := fmt.Errorf("source: %w", io.EOF)
	errTooLong := errors.New("longer") // stands for the error without a sentinel
	for _, tc := range []struct {
		name  string
		steps scriptedReader
		err   error // nil: a buffer that holds want
	}{
		{"exact", scriptedReader{{data: want}, {err: io.EOF}}, nil},
		{"exact, EOF with the data", scriptedReader{{data: want, err: io.EOF}}, nil},
		{"exact, in pieces", scriptedReader{{data: want[:3]}, {data: want[3:10]}, {data: want[10:]}, {err: io.EOF}}, nil},
		{"exact, with pauses", scriptedReader{{}, {data: want[:3]}, {}, {}, {data: want[3:]}, {}, {}, {err: io.EOF}}, nil},

		{"empty", scriptedReader{{err: io.EOF}}, io.ErrUnexpectedEOF},
		{"one byte", scriptedReader{{data: "0", err: io.EOF}}, io.ErrUnexpectedEOF},
		{"one byte short", scriptedReader{{data: want[1:]}, {err: io.EOF}}, io.ErrUnexpectedEOF},
		{"one byte short, EOF with the data", scriptedReader{{data: want[1:], err: io.EOF}}, io.ErrUnexpectedEOF},

		{"one byte long", scriptedReader{{data: want + "X"}, {err: io.EOF}}, errTooLong},
		{"one byte long, EOF with the data", scriptedReader{{data: want + "X", err: io.EOF}}, errTooLong},
		{"one byte long, on its own", scriptedReader{{data: want}, {}, {data: "X"}, {err: io.EOF}}, errTooLong},
		{"without an end", scriptedReader{{data: want}}, errTooLong},

		{"cut off", scriptedReader{{data: want[1:]}, {err: io.ErrUnexpectedEOF}}, io.ErrUnexpectedEOF},
		{"fails at once", scriptedReader{{err: errInjected}}, errInjected},
		{"fails part-way", scriptedReader{{data: want[1:]}, {err: errInjected}}, errInjected},
		{"fails with the last byte", scriptedReader{{data: want, err: errInjected}}, errInjected},
		{"fails after the last byte", scriptedReader{{data: want}, {err: errInjected}}, errInjected},
		{"fails with the byte too many", scriptedReader{{data: want + "X", err: errInjected}}, errInjected},
		{"an error wrapping EOF is no end", scriptedReader{{data: want}, {err: wrappedEOF}}, wrappedEOF},
		{"never progresses", scriptedReader{{data: want[1:]}, {}}, io.ErrNoProgress},
		{"never ends nor progresses", scriptedReader{{data: want}, {}}, io.ErrNoProgress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := janitorRegionCount()
			steps := append(scriptedReader{}, tc.steps...)
			r := &scratchReader{r: &steps}
			buf, err := NewBufferFromReaderExact(r, size, WithInsecureFallback())
			skipIfLockRefused(t, err)
			r.requireScratchWiped(t, size+1)
			if tc.err == nil {
				if err != nil {
					t.Fatalf("NewBufferFromReaderExact: %v", err)
				}
				if buf.Len() != size {
					t.Errorf("Len() = %d, want %d", buf.Len(), size)
				}
				requireContents(t, buf, want)
				_ = buf.Destroy()
				return
			}
			if buf != nil {
				_ = buf.Destroy()
				t.Fatalf("NewBufferFromReaderExact returned a buffer, and the error %v", err)
			}
			if tc.err == errTooLong { //nolint:errorlint // the marker itself, not an error under test
				if err == nil || !strings.Contains(err.Error(), "longer than 16 bytes") || errors.Is(err, io.ErrUnexpectedEOF) {
					t.Errorf("err = %v, want one that says the source is longer", err)
				}
			} else if !errors.Is(err, tc.err) {
				t.Errorf("err = %v, want %v", err, tc.err)
			}
			if tc.err == io.ErrUnexpectedEOF && errors.Is(err, io.EOF) { //nolint:errorlint // selects table rows
				t.Errorf("a short source reads as a regular end: %v", err)
			}
			if err != nil && (strings.Contains(err.Error(), want[1:4]) || strings.Contains(err.Error(), "X")) {
				t.Errorf("the error quotes the source: %v", err)
			}
			if after := janitorRegionCount(); after != before {
				t.Errorf("%d buffers are registered after the error, want %d", after, before)
			}
		})
	}
}

// Any split of the same bytes gives the same result, for every length around
// the size and for an ordinary and a closed-at-rest buffer.
func TestNewBufferFromReaderExact_AnyChunking(t *testing.T) {
	const src = "0123456789abcdefX"
	for name, wrap := range map[string]func(io.Reader) io.Reader{
		"plain":         func(r io.Reader) io.Reader { return r },
		"one byte":      iotest.OneByteReader,
		"half":          iotest.HalfReader,
		"data with EOF": iotest.DataErrReader,
	} {
		for _, n := range []int{0, 1, 15, 16, 17} {
			for _, opts := range [][]Option{{WithInsecureFallback()}, {WithInsecureFallback(), WithClosedAtRest()}} {
				buf, err := NewBufferFromReaderExact(wrap(strings.NewReader(src[:n])), 16, opts...)
				skipIfLockRefused(t, err)
				if (err == nil) != (n == 16) || (buf != nil) != (n == 16) {
					t.Errorf("%s: %d bytes for a size of 16 = (buffer: %v, %v)", name, n, buf != nil, err)
				}
				if buf != nil {
					requireContents(t, buf, src[:16])
					_ = buf.Destroy()
				}
			}
		}
	}
}

// It waits for the end of the source: a pipe that has delivered every byte is
// not done until it is closed, and a byte that follows is noticed.
func TestNewBufferFromReaderExact_WaitsForTheEnd(t *testing.T) {
	for _, extra := range []string{"", "X"} {
		pr, pw := io.Pipe()
		go func() {
			_, _ = io.WriteString(pw, "0123456789abcdef")
			// Returns only once it was read, so nothing here depends on time.
			_, _ = io.WriteString(pw, extra)
			_ = pw.Close()
		}()
		buf, err := NewBufferFromReaderExact(pr, 16, WithInsecureFallback())
		_ = pr.Close() // releases the writer, whatever was read
		skipIfLockRefused(t, err)
		if (err == nil) != (extra == "") {
			t.Errorf("with %d bytes after the secret: err = %v", len(extra), err)
		}
		_ = buf.Destroy()
	}
}

func TestNewBufferFromReaderExact_ReaderPanics(t *testing.T) {
	before := janitorRegionCount()
	r := &scratchReader{r: io.MultiReader(strings.NewReader("0123"), panickingReader{})}
	var err error
	v := func() (v any) {
		defer func() { v = recover() }()
		_, err = NewBufferFromReaderExact(r, 16, WithInsecureFallback())
		return nil
	}()
	skipIfLockRefused(t, err)
	if v != any(errInjected) {
		t.Fatalf("swallowed or replaced the reader's panic: %v", v)
	}
	r.requireScratchWiped(t, 17)
	if after := janitorRegionCount(); after != before {
		t.Errorf("%d buffers are registered after the panic, want %d", after, before)
	}
}

// A size no buffer can have is refused before the source is touched.
func TestNewBufferFromReaderExact_BadSize(t *testing.T) {
	const maxInt = int(^uint(0) >> 1)
	for _, size := range []int{-1, 0, maxInt} {
		r := &scratchReader{r: strings.NewReader("x")}
		buf, err := NewBufferFromReaderExact(r, size, WithInsecureFallback())
		if err == nil || buf != nil {
			_ = buf.Destroy()
			t.Errorf("size %d: (buffer: %v, %v), want an error", size, buf != nil, err)
		}
		if len(r.seen) != 0 {
			t.Errorf("size %d: the source was read", size)
		}
	}
}

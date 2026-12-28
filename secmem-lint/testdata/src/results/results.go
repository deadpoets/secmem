// Package results covers which results of a call carry the borrowed bytes.
package results

import (
	"bytes"
	"fmt"
	"io"

	"github.com/deadpoets/secmem"
)

type frame struct{ p []byte }

func (f *frame) send(w io.Writer) error       { _, err := w.Write(f.p); return err }
func (f *frame) split() ([]byte, bool, error) { return f.p, true, nil }
func (f *frame) fail() *frameErr              { return &frameErr{f.p} }

type frameErr struct{ p []byte }

func (*frameErr) Error() string { return "frame" }

var (
	found bool
	count int64
	last  error
	head  []byte
	one   byte
	char  rune
)

// clean: an error, a bool or a count says how the call went.
func clean(buf *secmem.SecureBuffer, w io.Writer) {
	_ = buf.WithBytesErr(func(p []byte) error {
		_, err := bytes.NewReader(p).WriteTo(w)
		return err
	})
	_ = buf.WithBytesErr(func(p []byte) error {
		f := &frame{p}
		return f.send(w)
	})
	_ = buf.WithBytesErr(func(p []byte) error {
		return func() error { _, err := w.Write(p); return err }()
	})
	_ = buf.WithBytesErr(func(p []byte) error {
		send := func() error { _, err := w.Write(p); return err }
		if err := send(); err != nil {
			return fmt.Errorf("send: %w", err)
		}
		return send()
	})
	_ = buf.WithBytes(func(p []byte) {
		_, _, found = bytes.Cut(p, []byte(":"))
		count, last = bytes.NewReader(p).WriteTo(w)
		m := map[string][]byte{"k": p}
		_, found = m["k"]
	})
}

// leaks: the other results of the same calls still carry them.
func leaks(buf *secmem.SecureBuffer) {
	_ = buf.WithBytes(func(p []byte) {
		head, _, found = bytes.Cut(p, []byte(":")) // want `secmem-lint: borrowed secret bytes assigned to a variable outside the closure`
		f := &frame{p}
		head, found, last = f.split()                 // want `secmem-lint: borrowed secret bytes assigned to a variable outside the closure`
		one, last = bytes.NewReader(p).ReadByte()     // want `secmem-lint: borrowed secret bytes assigned to a variable outside the closure`
		char, _, last = bytes.NewReader(p).ReadRune() // want `secmem-lint: borrowed secret bytes assigned to a variable outside the closure`
		m := map[string][]byte{"k": p}
		head, found = m["k"] // want `secmem-lint: borrowed secret bytes assigned to a variable outside the closure`
	})
	_ = buf.WithBytesErr(func(p []byte) error {
		return &frameErr{p} // want `secmem-lint: borrowed secret bytes returned from the closure`
	})
	_ = buf.WithBytesErr(func(p []byte) error {
		f := &frame{p}
		return f.fail() // want `secmem-lint: borrowed secret bytes returned from the closure`
	})
}

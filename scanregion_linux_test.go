//go:build linux

package secmem

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
)

// The scans of another process read each mapping in pieces, so that a scan of a
// large mapping does not need as much memory again. Each piece starts with the
// end of the one before, so a match that lies across the border is found.
const (
	scanWindow  = 1 << 20
	scanOverlap = 512 // more than any pattern, and than signalFrameNote looks back
)

// scanRegion hands visit the memory [start, end) of mem, piece by piece. A page
// that cannot be read is zeros, and a piece with none that can is left out. at is
// the address of img[0]. The first seen bytes of img were in the piece before: a
// match that ends there has been visited. img is reused. It returns the number of
// bytes read.
func scanRegion(mem io.ReaderAt, start, end uint64, visit func(img []byte, at uint64, seen int)) (read int64) {
	page := os.Getpagesize()
	buf := make([]byte, scanOverlap+scanWindow)
	seen := 0
	for at := start; at < end; {
		filled := seen + int(min(scanWindow, end-at)) //nolint:gosec // G115: at most scanWindow
		fresh := buf[seen:filled]
		clear(fresh)
		got := 0
		for pos := 0; pos < len(fresh); {
			n, err := mem.ReadAt(fresh[pos:], int64(at)+int64(pos)) //nolint:gosec // G115: a user-space address below 1<<47
			got += n
			pos += n
			if err != nil {
				pos = (pos/page + 1) * page // a hole: go on from the next page
			}
		}
		if got > 0 {
			visit(buf[:filled], at-uint64(seen), seen) //nolint:gosec // G115: at most scanOverlap
		}
		read += int64(got)
		at += uint64(len(fresh))
		seen = copy(buf, buf[max(0, filled-scanOverlap):filled])
	}
	return read
}

// newMatches returns where pattern starts in img, without the matches that the
// piece before already had.
func newMatches(img, pattern []byte, seen int) (at []int) {
	for off := 0; ; off++ {
		n := bytes.Index(img[off:], pattern)
		if n < 0 {
			return at
		}
		off += n
		if off+len(pattern) > seen {
			at = append(at, off)
		}
	}
}

// holedMemory is memory whose listed pages cannot be read.
type holedMemory struct {
	data  []byte
	holes map[int64]bool
}

func (m holedMemory) ReadAt(p []byte, off int64) (n int, err error) {
	page := int64(os.Getpagesize())
	for n < len(p) {
		at := off + int64(n)
		if at >= int64(len(m.data)) || m.holes[at/page] {
			return n, errors.New("cannot be read")
		}
		next := min((at/page+1)*page, int64(len(m.data)))
		n += copy(p[n:], m.data[at:next])
	}
	return n, nil
}

// TestScanRegion_FindsEachMatchOnce: the proofs that a secret is absent are worth
// nothing if the scan can miss one at the border of two pieces.
func TestScanRegion_FindsEachMatchOnce(t *testing.T) {
	page := os.Getpagesize()
	pattern := make([]byte, 64)
	fillBytes(pattern, sealedMarkerByte)
	size := 3*scanWindow + page
	places := map[string]int{
		"at the start":                0,
		"ending at the border":        scanWindow - len(pattern),
		"one byte over the border":    scanWindow - len(pattern) + 1,
		"across the border":           scanWindow - len(pattern)/2,
		"one byte before the border":  scanWindow - 1,
		"starting at the border":      scanWindow,
		"starting in the overlap":     2*scanWindow - scanOverlap,
		"after a hole":                2*scanWindow + 3*page,
		"in the last, short piece":    3*scanWindow + 8,
		"at the end":                  size - len(pattern),
		"across the last full border": 3*scanWindow - 1,
	}
	for name, place := range places {
		t.Run(name, func(t *testing.T) {
			mem := holedMemory{data: make([]byte, size), holes: map[int64]bool{int64(2*scanWindow/page + 2): true}}
			copy(mem.data[place:], pattern)
			var found []uint64
			read := scanRegion(mem, 0, uint64(size), func(img []byte, at uint64, seen int) { //nolint:gosec // G115: a small constant
				for _, off := range newMatches(img, pattern, seen) {
					found = append(found, at+uint64(off)) //nolint:gosec // G115: an offset into a slice
				}
			})
			if len(found) != 1 || found[0] != uint64(place) { //nolint:gosec // G115: a small constant
				t.Errorf("found at %d, want once at %d", found, place)
			}
			if want := int64(size - page); read != want {
				t.Errorf("read %d bytes, want %d: all but the hole", read, want)
			}
		})
	}
}

// TestScanRegion_HoleIsZeros: the buffer is reused, so a page that cannot be read
// must not show what the piece before had there.
func TestScanRegion_HoleIsZeros(t *testing.T) {
	page := os.Getpagesize()
	data := bytes.Repeat([]byte{0xA5}, 2*scanWindow)
	mem := holedMemory{data: data, holes: map[int64]bool{int64(scanWindow/page + 1): true}}
	pieces := 0
	scanRegion(mem, 0, uint64(len(data)), func(img []byte, _ uint64, seen int) {
		if pieces++; pieces == 2 && !bytes.Equal(img[seen+page:seen+2*page], make([]byte, page)) {
			t.Error("the hole shows bytes of the piece before")
		}
	})
	if pieces != 2 {
		t.Errorf("%d pieces, want 2", pieces)
	}
}

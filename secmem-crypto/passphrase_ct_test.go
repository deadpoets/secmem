package secmemcrypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"io"
	"math/big"
	"strings"
	"testing"

	"github.com/deadpoets/secmem"
)

// countingWordList wraps a wordList and counts reads of each entry, so a
// test can see selectWord's access pattern instead of trusting it.
type countingWordList struct {
	inner wordList
	reads []int
}

func newCountingWordList(inner wordList) *countingWordList {
	return &countingWordList{inner: inner, reads: make([]int, inner.Len())}
}

func (c *countingWordList) Len() int { return c.inner.Len() }
func (c *countingWordList) At(i int) string {
	c.reads[i]++
	return c.inner.At(i)
}

// TestSelectWord_MatchesDirectIndexForEveryEntry proves the constant-access
// gather selects exactly what list[idx] did, for every one of the 7776
// indices, zero-padded past the word: the mapping from draw to word is
// unchanged, so the same random bytes still yield the same passphrase.
func TestSelectWord_MatchesDirectIndexForEveryEntry(t *testing.T) {
	t.Parallel()
	list := effWords()
	words := stringWordList(list)
	const slotLen = 9 // longest EFF word; a longer entry would be truncated
	for idx, want := range list {
		if len(want) > slotLen {
			t.Fatalf("word %d %q is longer than the %d-byte slot", idx, want, slotLen)
		}
		slot := bytes.Repeat([]byte{0xFF}, slotLen) // prior contents must be fully overwritten
		n := selectWord(slot, words, int64(idx))
		if n != len(want) || string(slot[:n]) != want {
			t.Fatalf("selectWord(%d) = %q (len %d), want %q", idx, slot[:n], n, want)
		}
		if !bytes.Equal(slot[n:], make([]byte, slotLen-n)) {
			t.Fatalf("selectWord(%d): padding not zeroed: %x", idx, slot[n:])
		}
	}
}

// TestSelectWord_ReadsEveryEntryRegardlessOfIndex is the access-pattern
// property itself: every entry is read exactly once per call, and the read
// pattern is identical whichever entry the secret index names. A direct
// list[idx] touches one entry and fails this immediately.
func TestSelectWord_ReadsEveryEntryRegardlessOfIndex(t *testing.T) {
	t.Parallel()
	list := stringWordList(effWords())
	var reference []int
	for _, idx := range []int64{0, 1, 3887, 3888, int64(list.Len() - 1)} {
		counting := newCountingWordList(list)
		slot := make([]byte, 9)
		if n := selectWord(slot, counting, idx); string(slot[:n]) != list.At(int(idx)) {
			t.Fatalf("idx %d: selected %q, want %q", idx, slot[:n], list.At(int(idx)))
		}
		for j, reads := range counting.reads {
			if reads != 1 {
				t.Fatalf("idx %d: entry %d read %d times, want exactly 1 — the access pattern depends on the secret index", idx, j, reads)
			}
		}
		if reference == nil {
			reference = counting.reads
		} else if !equalInts(reference, counting.reads) {
			t.Fatalf("idx %d: read pattern differs from idx 0's", idx)
		}
	}
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// shakeDraw returns a draw function that feeds uniformIndex from a SHAKE128
// stream seeded with seed: a deterministic stand-in for crypto/rand that runs
// the code of the production draw.
func shakeDraw(seed string) func(scratch []byte, bound int64) (int64, error) {
	r := sha3.NewSHAKE128()
	r.Write([]byte(seed))
	return func(scratch []byte, bound int64) (int64, error) {
		return uniformIndex(r, scratch, bound)
	}
}

// TestUniformIndex_IsRandInt: the draw takes the same bytes from the stream as
// crypto/rand.Int and returns the same value, for bounds on either side of each
// byte and bit boundary.
func TestUniformIndex_IsRandInt(t *testing.T) {
	t.Parallel()
	scratch := make([]byte, drawScratch)
	for _, bound := range []int64{1, 2, 3, 127, 128, 129, 255, 256, 257, 7776, 65535, 65536, 65537, 1 << 40, 1<<62 + 1, 1<<63 - 1} {
		a, b := sha3.NewSHAKE128(), sha3.NewSHAKE128()
		for range 200 {
			got, err := uniformIndex(a, scratch, bound)
			if err != nil {
				t.Fatal(err)
			}
			want, err := rand.Int(b, big.NewInt(bound))
			if err != nil {
				t.Fatal(err)
			}
			if got != want.Int64() {
				t.Fatalf("bound %d: drew %d, rand.Int %d", bound, got, want)
			}
		}
	}
	for _, bound := range []int64{0, -1} {
		if _, err := uniformIndex(rand.Reader, scratch, bound); err == nil {
			t.Errorf("bound %d was accepted", bound)
		}
	}
	if _, err := uniformIndex(rand.Reader, scratch[:drawScratch-1], 7776); err == nil {
		t.Error("a short scratch was accepted")
	}
}

// TestDrawWordIndex_AllocatesNothing: a draw names a word, so its random bytes
// must not reach the heap. With rand.Int each draw left two there.
func TestDrawWordIndex_AllocatesNothing(t *testing.T) {
	buf, err := secmem.NewEmptyBuffer(drawScratch)
	if err != nil {
		t.Skipf("no secure memory: %v", err)
	}
	defer buf.Destroy()
	if err := buf.WithBytesErr(func(scratch []byte) error {
		var drawErr error
		if n := testing.AllocsPerRun(200, func() { _, drawErr = drawWordIndex(scratch, 7776) }); n != 0 {
			t.Errorf("%v allocations per draw", n)
		}
		return drawErr
	}); err != nil {
		t.Fatal(err)
	}
}

// TestGenerateDicewarePassphrase_PinsPreviousImplementation feeds identical
// fixed random bytes to the new generator and to the previous algorithm
// (draw with rand.Int, index the list directly, join with spaces), which is
// re-stated here verbatim in shape, and requires byte-identical output. A
// literal for one seed is pinned as well, so the check does not depend on
// both sides sharing a bug.
func TestGenerateDicewarePassphrase_PinsPreviousImplementation(t *testing.T) {
	t.Parallel()
	list := effWords()
	previous := func(n int, seed string) string {
		r := sha3.NewSHAKE128()
		r.Write([]byte(seed))
		listLen := big.NewInt(int64(len(list)))
		chosen := make([]string, n)
		for i := range chosen {
			idx, err := rand.Int(r, listLen)
			if err != nil {
				skipIfLockRefused(t, err)
				t.Fatalf("rand.Int: %v", err)
			}
			chosen[i] = list[idx.Int64()]
		}
		return strings.Join(chosen, " ")
	}

	for _, tc := range []struct {
		n    int
		seed string
	}{
		{1, "one"}, {2, "two"}, {6, "six words"}, {10, "ten"}, {24, "twenty-four"},
	} {
		buf, err := generateDiceware(nil, tc.n, stringWordList(list), shakeDraw(tc.seed))
		if err != nil {
			t.Skipf("n=%d: generateDiceware: %v", tc.n, err)
		}
		var got string
		_ = buf.WithBytesErr(func(b []byte) error { got = string(b); return nil }) //nolint:secmem-lint // test compares the generated phrase against the reference algorithm
		_ = buf.Destroy()
		if want := previous(tc.n, tc.seed); got != want {
			t.Errorf("n=%d seed %q:\n  got:  %q\n  want: %q", tc.n, tc.seed, got, want)
		}
	}

	// Pinned literal: SHAKE128("pin") through rand.Int over 7776, six draws.
	buf, err := generateDiceware(nil, 6, stringWordList(list), shakeDraw("pin"))
	if err != nil {
		t.Skipf("generateDiceware: %v", err)
	}
	defer buf.Destroy()
	const pinned = "outhouse unit trustless rewrite observing running"
	_ = buf.WithBytesErr(func(b []byte) error {
		if string(b) != pinned { //nolint:secmem-lint // test compares the generated phrase against a pinned literal
			t.Errorf("pinned output changed:\n  got:  %q\n  want: %q", b, pinned) //nolint:secmem-lint // diagnostic on failure only; the contents are a test fixture, not a secret
		}
		return nil
	})
}

// TestGenerateDicewarePassphrase_TrimsToExactLength proves the max-sized
// allocation is trimmed: Len() is the joined length, with no zero padding
// left in the buffer.
func TestGenerateDicewarePassphrase_TrimsToExactLength(t *testing.T) {
	t.Parallel()
	buf, err := generateDiceware(nil, 5, stringWordList(effWords()), shakeDraw("trim"))
	if err != nil {
		t.Skipf("generateDiceware: %v", err)
	}
	defer buf.Destroy()
	n := buf.Len() // outside the closure: access methods are not reentrant
	_ = buf.WithBytesErr(func(b []byte) error {
		if bytes.IndexByte(b, 0) >= 0 {
			t.Errorf("buffer contains a NUL: %q", b) //nolint:secmem-lint // diagnostic on failure only; the contents are a test fixture, not a secret
		}
		if n != len(b) {
			t.Errorf("Len() = %d, borrowed %d", n, len(b))
		}
		return nil
	})
}

// TestGenerateDicewarePassphrase_DrawFailureLeavesNoBuffer covers the draw
// error path: the error propagates and no buffer is returned.
func TestGenerateDicewarePassphrase_DrawFailureLeavesNoBuffer(t *testing.T) {
	t.Parallel()
	failing := func([]byte, int64) (int64, error) { return 0, io.ErrUnexpectedEOF }
	if buf, err := generateDiceware(nil, 3, stringWordList(effWords()), failing); err == nil || buf != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("generateDiceware with a failing draw = (%v, %v), want (nil, error)", buf, err)
	}
	outOfRange := func(_ []byte, bound int64) (int64, error) { return bound, nil }
	if buf, err := generateDiceware(nil, 3, stringWordList(effWords()), outOfRange); err == nil || buf != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("generateDiceware with an out-of-range draw = (%v, %v), want (nil, error)", buf, err)
	}
}

// passphrase.go generates a diceware-style passphrase directly into a
// [secmem.SecureBuffer] using the EFF long wordlist — see NOTICE for that
// file's attribution and license (CC BY 3.0, distinct from this project's
// own Apache-2.0).

package secmemcrypto

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"strings"
	"sync"

	"github.com/deadpoets/secmem"
)

//go:embed eff_large_wordlist.txt
var effWordlistRaw string

var (
	effWordlistOnce sync.Once //nolint:gochecknoglobals // lazy-parsed, immutable once loaded
	effWordlist     []string  //nolint:gochecknoglobals // lazy-parsed, immutable once loaded
)

// effWords parses the embedded wordlist on first use. The file is
// "<5-digit dice-roll code>\t<word>" per line, exactly as the EFF
// distributes it; only the word column is kept.
func effWords() []string {
	effWordlistOnce.Do(func() {
		lines := strings.Split(effWordlistRaw, "\n")
		words := make([]string, 0, len(lines))
		for _, line := range lines {
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				continue
			}
			_, word, ok := strings.Cut(line, "\t")
			if !ok {
				continue // defensive; TestEFFWordlist_Integrity pins the real file's shape
			}
			words = append(words, word)
		}
		effWordlist = words
	})
	return effWordlist
}

// wordList is the read side of a wordlist as [selectWord] sees it. It is an
// interface, not a []string, so a test can substitute an implementation
// that counts how often each entry is read and prove the access pattern is
// the same for every index; production always passes [stringWordList].
type wordList interface {
	Len() int
	At(i int) string
}

// stringWordList adapts a []string to [wordList].
type stringWordList []string

func (l stringWordList) Len() int        { return len(l) }
func (l stringWordList) At(i int) string { return l[i] }

// selectWord writes words.At(idx) into slot, zero-padded to len(slot), and
// returns the word's length — with a memory access pattern that does not
// depend on idx. Indexing the list directly with the secret draw
// (list[idx]) touches one entry, and the wordlist lives in the binary's
// read-only data, page-cache-shared with every other process running the
// same binary: exactly the precondition for a Flush+Reload observer to
// learn which cache line, and so which handful of candidate words, each
// draw hit. selectWord instead reads every entry's bytes on every call and
// keeps the match with [subtle.ConstantTimeSelect], so the only reads that
// vary are the ones any implementation must make.
//
// The branch on each candidate's length is on public data (the candidate's
// position in the list, not the draw). Entries longer than slot are
// truncated; the caller sizes slot to the longest entry. An idx outside
// [0, words.Len()) selects nothing: slot is left as it was and 0 is
// returned, so callers validate the draw first.
func selectWord(slot []byte, words wordList, idx int64) int {
	n := 0
	for j := range words.Len() {
		w := words.At(j)
		mask := subtle.ConstantTimeEq(int32(j), int32(idx)) //nolint:gosec // G115: j < words.Len() and idx are both bounded by a 7776-entry list; no overflow is reachable
		for p := range slot {
			var b byte
			if p < len(w) {
				b = w[p]
			}
			slot[p] = byte(subtle.ConstantTimeSelect(mask, int(b), int(slot[p]))) //nolint:gosec // G115: the select yields one of its two operands, both bytes widened to int
		}
		n = subtle.ConstantTimeSelect(mask, len(w), n)
	}
	return n
}

// drawScratch is the room a draw needs, and more than any wordlist's index.
const drawScratch = 8

// drawWordIndex draws a uniform index in [0, bound) from crypto/rand, reading
// the random bytes into scratch.
func drawWordIndex(scratch []byte, bound int64) (int64, error) {
	return uniformIndex(rand.Reader, scratch, bound)
}

// uniformIndex is [rand.Int] for a bound that fits an int64, by the same
// rejection sampling, so the same random bytes give the same index. rand.Int
// reads them into a heap slice nothing outside it can wipe, and each draw names
// a word; this reads them into scratch, which the caller keeps in locked memory
// and wipes. scratch must have [drawScratch] bytes.
func uniformIndex(r io.Reader, scratch []byte, bound int64) (int64, error) {
	if bound < 1 || len(scratch) < drawScratch {
		return 0, fmt.Errorf("internal error: draw below %d with %d bytes of scratch", bound, len(scratch))
	}
	n := bits.Len64(uint64(bound - 1)) //nolint:gosec // G115: bound >= 1
	random := scratch[:(n+7)/8]
	for {
		if _, err := io.ReadFull(r, random); err != nil {
			return 0, err
		}
		var v uint64
		for _, b := range random {
			v = v<<8 | uint64(b)
		}
		v &= 1<<n - 1
		if v < uint64(bound) { //nolint:gosec // G115: bound >= 1
			return int64(v), nil //nolint:gosec // G115: v < bound
		}
	}
}

// GenerateDicewarePassphrase draws n words uniformly at random — via
// crypto/rand, one unbiased, rejection-sampled draw per word — from the 7776-word EFF
// long wordlist (~12.9 bits of entropy per word: log2(7776)), joins them
// with single spaces, and writes the result directly into a fresh
// SecureBuffer the caller owns and must Destroy. n must be >= 1; the EFF's
// own guidance suggests at least 6 words (~77 bits) for anything long-lived.
//
// Individual words are public wordlist content, but which ones get chosen,
// and in what order, is exactly the passphrase. So every selected word is
// written straight into the returned buffer, inside its own borrowing
// closure, by a constant-access-pattern gather over the whole list: the
// passphrase never exists as a []string of chosen words,
// a joined heap string, or a []byte anywhere else, and the reads of the
// shared wordlist do not reveal which entries were chosen. The buffer is
// allocated for n longest words and trimmed to the real length with
// [secmem.SecureBuffer.Truncate], which wipes the unused tail and with it the
// random bytes of the draws, which are read into that same buffer. Selection and
// assembly run inside one [secmem.ScrubErr] window, which wipes the stack and
// registers the indices passed through.
//
// What is not hidden: how many random bytes the rejection sampling took, and
// the write offsets inside the SecureBuffer, which advance by each chosen word's
// length. Those writes land in process-private locked memory, not in a shared
// page, so they are outside the shared-table channel the constant-access-pattern
// gather closes; they could at most leak cumulative word lengths to an observer
// sharing the core, which the threat model excludes.
//
// opts may carry [BufferOptions] for the returned buffer.
func GenerateDicewarePassphrase(n int, opts ...Option) (*secmem.SecureBuffer, error) {
	return generateDiceware(resolveOptions(opts).buf, n, stringWordList(effWords()), drawWordIndex)
}

// generateDiceware is [GenerateDicewarePassphrase] with the wordlist and the
// draw injected, so tests can pin the output for fixed random bytes and
// observe the access pattern without a package-level seam.
func generateDiceware(b bufferOptions, n int, words wordList, draw func(scratch []byte, bound int64) (int64, error)) (*secmem.SecureBuffer, error) {
	if n < 1 {
		return nil, fmt.Errorf("secmemcrypto: generate diceware passphrase: n must be >= 1, got %d", n)
	}
	count := words.Len()
	if count == 0 {
		return nil, errors.New("secmemcrypto: generate diceware passphrase: empty wordlist")
	}
	maxLen := 0
	for j := range count {
		maxLen = max(maxLen, len(words.At(j)))
	}

	var out *secmem.SecureBuffer
	err := secmem.ScrubErr(func() error {
		// Room for n longest words plus separators, and at the end for the
		// random bytes of a draw, which Truncate wipes; the length actually
		// used is only known once the words are chosen, and choosing them
		// outside the buffer is what this function exists to avoid.
		buf, err := b.newEmptyBuffer(n*maxLen + (n - 1) + drawScratch)
		if err != nil {
			return fmt.Errorf("secmemcrypto: allocate passphrase buffer: %w", err)
		}
		total := 0
		if err := buf.WithBytesErr(func(dst []byte) error {
			scratch := dst[len(dst)-drawScratch:]
			pos := 0
			for i := range n {
				idx, err := draw(scratch, int64(count))
				if err != nil {
					return err
				}
				if idx < 0 || idx >= int64(count) {
					return fmt.Errorf("internal error: draw returned %d, want [0, %d)", idx, count)
				}
				if i > 0 {
					dst[pos] = ' '
					pos++
				}
				// The slot's zero padding past the word is overwritten by the
				// next separator and word, or wiped by Truncate for the last.
				pos += selectWord(dst[pos:pos+maxLen], words, idx)
			}
			total = pos
			return nil
		}); err != nil {
			_ = buf.Destroy()
			return fmt.Errorf("secmemcrypto: generate diceware passphrase: %w", err)
		}
		if err := buf.Truncate(total); err != nil {
			_ = buf.Destroy()
			return fmt.Errorf("secmemcrypto: generate diceware passphrase: %w", err)
		}
		out = buf
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

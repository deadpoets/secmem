//go:build linux

// Out-of-process proof that a sealed buffer is ciphertext to a reader that
// does not go through its mapping. /proc/<pid>/mem is such a reader: it ignores
// PROT_NONE. The buffers are built with WithoutMemfdSecret, because on
// memfd_secret the kernel refuses the read and there would be nothing to see.
//
// The victim seals one buffer normally and one with WithUnauthenticatedSeal,
// which does not encrypt. The second is the control: the same scan must find
// its contents. The scan also looks for what would decrypt the first one, the
// root key and the keystream, anywhere in the process; the victim's prekey is
// set to known bytes so that this process can compute them.
//
// The second test stops the victim after Unseal instead, whose last step is a
// use of the keystream: nothing runs after it that would overwrite what it left.

package secmem

import (
	"bufio"
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// sealedVictimEnv selects what the victim has done when it is scanned.
const (
	sealedVictimEnv   = "SECMEM_SEALED_EXTRACTION_VICTIM"
	victimSealsLast   = "sealed"
	victimUnsealsLast = "unsealed"
)

// Contents and prekey are derived, so none of them is in the binary, and each
// byte is written straight to locked memory.
func sealedMarkerByte(i int) byte  { return 0xC3 ^ byte(i*11+5) }
func sealedControlByte(i int) byte { return 0x3C ^ byte(i*13+9) }
func sealedPrekeyByte(i int) byte  { return byte(i*i>>3) ^ byte(i*29+17) }

const sealedMarkerLen = 64

func fillBytes(p []byte, f func(int) byte) {
	for i := range p {
		p[i] = f(i)
	}
}

// TestExtractionSealedVictimHelper is the victim subprocess, a no-op otherwise.
func TestExtractionSealedVictimHelper(t *testing.T) {
	mode := os.Getenv(sealedVictimEnv)
	if mode == "" {
		return
	}
	fail := func(step string, err error) {
		if errors.Is(err, ErrNoSecureMemory) || isLockRefused(err) {
			fmt.Printf("SKIP %s: %v\n", step, err)
			os.Exit(0)
		}
		fmt.Printf("ERR %s: %v\n", step, err)
		os.Exit(3)
	}
	// Create the prekey, then replace its bytes before anything is sealed.
	if err := sealKeys.withPrekey(0, func([]byte, uint64) error { return nil }); err != nil {
		fail("prekey", err)
	}
	if err := mprotectSecretMem(sealKeys.region, 3); err != nil {
		fail("mprotect", err)
	}
	fillBytes(sealKeys.region.inner[:sealPrekeyLen], sealedPrekeyByte)
	if err := mprotectSecretMem(sealKeys.region, 1); err != nil {
		fail("mprotect", err)
	}

	newSealed := func(f func(int) byte, opts ...Option) *SecureBuffer {
		buf, err := NewEmptyBuffer(sealedMarkerLen, append(opts, WithoutMemfdSecret())...)
		if err != nil {
			fail("NewEmptyBuffer", err)
		}
		if err := buf.WithBytes(func(p []byte) { fillBytes(p, f) }); err != nil {
			fail("WithBytes", err)
		}
		if err := buf.Seal(); err != nil {
			fail("Seal", err)
		}
		return buf
	}
	sealed := newSealed(sealedMarkerByte)
	control := newSealed(sealedControlByte, WithUnauthenticatedSeal())
	unseal := func() {
		if err := sealed.Unseal(); err != nil {
			fail("Unseal", err)
		}
	}
	switch mode {
	case victimSealsLast:
		// A whole cycle more, so that what Unseal leaves behind is scanned too.
		unseal()
		if err := sealed.Seal(); err != nil {
			fail("Seal", err)
		}
	case victimUnsealsLast:
		if err := withPendingPreemption(unseal); err != nil {
			fail("signal mask", err)
		}
	}

	fmt.Printf("READY %d %d %s %d\n", os.Getpid(), sealed.janitorKey, hex.EncodeToString(sealed.sealNonce[:]), len(sealed.region().inner))
	_ = os.Stdout.Sync()
	_, _ = io.ReadFull(os.Stdin, make([]byte, 1)) // until the parent closes stdin
	_ = sealed.Destroy()
	_ = control.Destroy()
	os.Exit(0)
}

// withPendingPreemption runs fn with the runtime's preemption signal pending and
// blocked on this thread, and lets it through as soon as fn returns. The kernel
// then saves the registers, as fn left them, to the signal stack. That is what a
// collection does to a Scrub window it wants to stop, minus the luck.
func withPendingPreemption(fn func()) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var block, prev unix.Sigset_t
	if err := sigaddset(&block, unix.SIGURG); err != nil {
		return err
	}
	if err := unix.PthreadSigmask(unix.SIG_BLOCK, &block, &prev); err != nil {
		return err
	}
	if err := unix.Tgkill(os.Getpid(), unix.Gettid(), unix.SIGURG); err != nil {
		return err
	}
	fn()
	return unix.PthreadSigmask(unix.SIG_SETMASK, &prev, nil)
}

// TestExternalExtraction_SealedBufferIsCiphertext: while a buffer is sealed, no
// readable memory of the process holds its contents or what decrypts them.
func TestExternalExtraction_SealedBufferIsCiphertext(t *testing.T) {
	scanSealedVictim(t, victimSealsLast)
}

// TestExternalExtraction_UnsealLeavesNoKey: nor does Unseal leave the root key
// or the keystream behind, on a dead stack or in registers that a preemption
// then saves. The root key decrypts every other buffer sealed at the time.
func TestExternalExtraction_UnsealLeavesNoKey(t *testing.T) {
	scanSealedVictim(t, victimUnsealsLast)
}

// scanSealedVictim is the parent.
func scanSealedVictim(t *testing.T, mode string) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestExtractionSealedVictimHelper$")
	cmd.Env = append(os.Environ(), sealedVictimEnv+"="+mode)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start victim: %v", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	var (
		pid, total int
		id         uint64
		nonceHex   string
	)
	lines := bufio.NewScanner(stdout)
	for pid == 0 && lines.Scan() {
		line := lines.Text()
		switch {
		case strings.HasPrefix(line, "SKIP "):
			t.Skip(line)
		case strings.HasPrefix(line, "ERR "):
			t.Fatal(line)
		case strings.HasPrefix(line, "READY "):
			if _, err := fmt.Sscanf(line, "READY %d %d %s %d", &pid, &id, &nonceHex, &total); err != nil {
				t.Fatalf("parse %q: %v", line, err)
			}
		}
	}
	if pid == 0 {
		t.Fatal("victim did not report READY")
	}

	nonce, err := hex.DecodeString(nonceHex)
	if err != nil {
		t.Fatal(err)
	}
	prekey := make([]byte, sealPrekeyLen)
	fillBytes(prekey, sealedPrekeyByte)
	root := sha512.Sum512(prekey)
	masked := func(mask byte) []byte {
		b := bytes.Clone(root[:])
		for i := range b {
			b[i] ^= mask
		}
		return b
	}
	marker, control := make([]byte, sealedMarkerLen), make([]byte, sealedMarkerLen)
	fillBytes(marker, sealedMarkerByte)
	fillBytes(control, sealedControlByte)
	ks := referenceKeystream(prekey, id, nonce, total)
	ciphertext := bytes.Clone(marker)
	for i := range ciphertext {
		ciphertext[i] ^= ks[i]
	}

	// Half of each value is enough to give it away, so each half counts.
	secrets := map[string][]byte{
		"the sealed plaintext":          marker,
		"the root key":                  root[:],
		"the inner HMAC pad":            masked(0x36),
		"the outer HMAC pad":            masked(0x5c),
		"the first keystream block":     ks[:sealRootLen],
		"the last keystream block used": ks[len(ks)-sealRootLen:],
	}
	if mode == victimUnsealsLast {
		delete(secrets, "the sealed plaintext") // it is in the open buffer, where it belongs
	}
	// SHA-512 keeps its state as words, so each digest is looked for that way too.
	for name, s := range maps.Clone(secrets) {
		if name != "the sealed plaintext" {
			secrets[name+", as SHA-512 state"] = sha512StateWords(s)
		}
	}
	hits := map[string][]string{}
	controlHits, ciphertextHits := 0, 0
	readable := scanProcess(t, pid, func(img []byte, start uint64, mapping string) {
		controlHits += bytes.Count(img, control)
		ciphertextHits += bytes.Count(img, ciphertext)
		for name, s := range secrets {
			for i, half := range [][]byte{s[:len(s)/2], s[len(s)/2:]} {
				for off := 0; ; off++ {
					n := bytes.Index(img[off:], half)
					if n < 0 {
						break
					}
					off += n
					hits[name] = append(hits[name], fmt.Sprintf("half %d at %#x in %s%s",
						i+1, start+uint64(off), mapping, signalFrameNote(img, off-i*len(half)))) //nolint:gosec // G115: an offset into a slice
				}
			}
		}
	})

	if controlHits == 0 || ciphertextHits == 0 && mode == victimSealsLast {
		msg := fmt.Sprintf("in %d MiB of readable memory the scan found the unencrypted control %d times and the sealed ciphertext %d times; it needs both to prove anything",
			readable>>20, controlHits, ciphertextHits)
		if os.Geteuid() == 0 {
			t.Fatal(msg)
		}
		t.Skip(msg)
	}
	for name, at := range hits {
		t.Errorf("%s was found %d time(s) in the memory of the process:\n\t%s", name, len(at), strings.Join(at, "\n\t"))
	}
	t.Logf("scanned %d MiB: control found %d time(s), ciphertext %d", readable>>20, controlHits, ciphertextHits)
}

// sha512StateWords returns the digest b as the eight words it is encoded from,
// in this machine's byte order.
func sha512StateWords(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i += 8 {
		out = binary.NativeEndian.AppendUint64(out, binary.BigEndian.Uint64(b[i:]))
	}
	return out
}

// signalFrameNote says so if off is where an x86 FXSAVE image keeps X0, which is
// how the kernel saves the vector registers when it delivers a signal. The
// image has MXCSR at byte 24, usually 0x1f80 plus sticky flags, and X0 at 160.
func signalFrameNote(img []byte, off int) string {
	if off >= 160 && binary.LittleEndian.Uint32(img[off-136:])&^0x3f == 0x1f80 {
		return " (X0 onwards in the registers saved for a signal)"
	}
	return ""
}

// scanProcess hands visit every mapping of pid that can be read through
// /proc/<pid>/mem, PROT_NONE ones included, and returns how many bytes that
// was. Reservations over 1 GiB (the race detector's) are skipped.
func scanProcess(t *testing.T, pid int, visit func(img []byte, start uint64, mapping string)) (readable int64) {
	t.Helper()
	mem, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
	if err != nil {
		if os.Geteuid() == 0 {
			t.Fatalf("open the victim's memory as root: %v", err)
		}
		t.Skipf("open the victim's memory: %v", err)
	}
	defer func() { _ = mem.Close() }()
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		t.Fatalf("read the victim's maps: %v", err)
	}
	page := os.Getpagesize()
	for line := range strings.Lines(string(maps)) {
		lo, hi, ok := strings.Cut(strings.Fields(line)[0], "-")
		start, err1 := strconv.ParseUint(lo, 16, 64)
		end, err2 := strconv.ParseUint(hi, 16, 64)
		if !ok || err1 != nil || err2 != nil || end-start > 1<<30 {
			continue
		}
		img := make([]byte, end-start)
		read := 0
		for pos := 0; pos < len(img); {
			n, err := mem.ReadAt(img[pos:min(pos+1<<20, len(img))], int64(start)+int64(pos)) //nolint:gosec // G115: a user-space address below 1<<47
			read += n
			pos += n
			if err != nil {
				pos = (pos/page + 1) * page // a hole: go on from the next page
			}
		}
		if read > 0 {
			readable += int64(read)
			visit(img, start, strings.Join(strings.Fields(line), " "))
		}
	}
	return readable
}

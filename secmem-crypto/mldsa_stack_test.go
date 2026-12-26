//go:build go1.27 && !race

// In-process measurements of the stack ML-DSA uses: how deep the standard
// library's sign reaches below its caller, and what it leaves there. They
// read the dead stack below the test's own frame, which is sound only while
// the goroutine's stack does not move; a collection can shrink it, so the
// collector is held off for each probe and a probe whose stack moved is
// retried. Excluded under -race, whose instrumentation changes every frame.

package secmemcrypto

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
	"unsafe"

	"github.com/deadpoets/secmem"
)

const (
	// mldsaPaintSize is how much stack below the probe is painted before an
	// operation and read back after it. It must exceed mldsaStackBand, to see
	// past it, and stay within the compiler's 128 KiB limit for a stack
	// variable.
	mldsaPaintSize = 124 << 10
	mldsaPaintByte = 0xA5
	// mldsaProbeSkip is the top of the painted range left unread: the
	// operation's call into it and the snapshot copy run there.
	mldsaProbeSkip = 4 << 10
	// mldsaSnapLo is how far above the deep end of the paint the snapshot
	// starts, clear of the paint frame's own header.
	mldsaSnapLo = 512
)

var mldsaPaintSink byte

//go:noinline
func mldsaPaintStack() {
	var b [mldsaPaintSize]byte
	for i := range b {
		b[i] = mldsaPaintByte
	}
	mldsaPaintKeep(&b)
}

//go:noinline
func mldsaPaintKeep(b *[mldsaPaintSize]byte) { mldsaPaintSink = b[0] }

// mldsaStackProbe paints the stack below its own frame, runs op, and returns
// a snapshot of the painted range below the first mldsaProbeSkip bytes,
// ordered from deep to shallow, and how deep op wrote: the distance from
// the probe's frame to the deepest byte that no longer holds the paint.
func mldsaStackProbe(t *testing.T, op func()) (snap mldsaSnap, depth int) {
	t.Helper()
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	for range 8 {
		snap, depth, moved := mldsaStackProbeOnce(op)
		if !moved {
			return snap, depth
		}
	}
	t.Skip("the goroutine's stack moved under every probe")
	return mldsaSnap{}, 0
}

//go:noinline
func mldsaStackProbeOnce(op func()) (snap mldsaSnap, depth int, moved bool) {
	snap.b = make([]byte, mldsaPaintSize-mldsaProbeSkip)
	var anchor byte
	//nolint:gosec // G103: the probe's own frame address, compared and used as the stack origin.
	top := uintptr(unsafe.Pointer(&anchor))
	mldsaPaintStack()
	op()
	//nolint:gosec // G103: as above.
	if uintptr(unsafe.Pointer(&anchor)) != top {
		return mldsaSnap{}, 0, true // checked before the read: a moved stack may not extend this far down
	}
	// Dead stack below this frame, inside the range the paint just grew the
	// stack over. unsafe.Add from the anchor's own pointer, not a uintptr
	// turned back into one, which vet's unsafeptr check rightly rejects.
	//nolint:gosec // G103: audited, as above.
	low := unsafe.Add(unsafe.Pointer(&anchor), -(mldsaPaintSize - mldsaSnapLo))
	copy(snap.b, unsafe.Slice((*byte)(low), len(snap.b)))
	lo := uintptr(low)
	snap.base, snap.top = lo, top
	for i, c := range snap.b {
		if c != mldsaPaintByte {
			return snap, int(top - (lo + uintptr(i))), false
		}
	}
	return snap, 0, false
}

// mldsaSnap is a probe's copy of the dead stack: b[i] was at address
// base+i, and top is the probe frame's address.
type mldsaSnap struct {
	b         []byte
	base, top uintptr
}

func (s mldsaSnap) depth(i int) int { return int(s.top - (s.base + uintptr(i))) }

// linkage reports whether byte i lies in an aligned word that is a frame
// link — a code address or an address in this goroutine's stack — rather
// than data. A frame's saved return address and frame pointer are written
// by its own call, so they are what a function leaves below a wipe it runs
// itself: on arm64 the core's 32 KiB Scrub band leaves its own LR and FP
// just below the band (measured: a return address and a stack pointer at
// 33.4 KiB, nothing else). They locate code and stack; they hold no key.
func (s mldsaSnap) linkage(i int) bool {
	w := (s.base + uintptr(i)) &^ 7
	if w < s.base || w+8 > s.base+uintptr(len(s.b)) {
		return false
	}
	off := int(w - s.base)
	v := uintptr(binary.LittleEndian.Uint64(s.b[off : off+8]))
	if v > s.top-1<<20 && v < s.top+1<<20 {
		return true
	}
	return runtime.FuncForPC(v) != nil
}

// residue reports whether byte i, between mldsaProbeSkip and mldsaStackBand
// below the probe, holds something an operation wrote and nothing wiped:
// not the paint, not zero, not a frame link. Below the band is not counted
// — the standard library's sign never reaches it, and an asynchronous
// preemption landing inside the band's own wipe pushes its register save
// there, which is not this package's residue.
func (s mldsaSnap) residue(i int) bool {
	if d := s.depth(i); d < mldsaProbeSkip || d >= mldsaStackBand {
		return false
	}
	c := s.b[i]
	return c != 0 && c != mldsaPaintByte && !s.linkage(i)
}

// mldsaDeepResidue counts the residue bytes of a snapshot.
func mldsaDeepResidue(s mldsaSnap) int {
	n := 0
	for i := range s.b {
		if s.residue(i) {
			n++
		}
	}
	return n
}

// mldsaResidueWhere describes, for a failure message, the runs of residue
// bytes: each run's depth and its bytes, first 16 runs.
func mldsaResidueWhere(s mldsaSnap) string {
	var b strings.Builder
	runs := 0
	for i := 0; i < len(s.b) && runs < 16; i++ {
		if !s.residue(i) {
			continue
		}
		j := i
		for j < len(s.b) && s.residue(j) {
			j++
		}
		fmt.Fprintf(&b, "%d: %x; ", s.depth(i), s.b[i:j])
		runs++
		i = j
	}
	return b.String()
}

func mldsaProbeSigner(t *testing.T, params mldsa.Parameters) (*MLDSASigner, []byte) {
	t.Helper()
	mldsaBudget()
	k, err := GenerateMLDSASigner(params)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	t.Cleanup(func() { _ = k.Destroy() })
	var seed []byte
	if err := k.WithSeed(func(s []byte) error {
		seed = bytes.Clone(s) //nolint:secmem-lint // test egress of a throwaway key, to rebuild it outside the buffer
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return k, seed
}

// bareSign is the standard library's sign on the key in the buffer, with
// none of this package's stack hygiene: the thing mldsaStackBand is sized
// against.
func bareSign(t *testing.T, k *MLDSASigner, msg []byte) {
	if err := k.keyBuf.WithBytesErr(func(region []byte) error {
		sk, err := mldsaRegionKey(region)
		if err != nil {
			return err
		}
		_, err = sk.Sign(nil, msg, nil)
		return err
	}); err != nil {
		t.Error(err)
	}
}

// TestMLDSASign_StackDepthWithinBand measures how far below its caller the
// standard library's ML-DSA sign and key expansion write, for every
// parameter set, and fails when either no longer fits in mldsaStackBand
// with a margin for the frames between the probe and the band's own call
// and for an asynchronous preemption's register save. A new toolchain that
// deepens either lands here, not in a residue scan.
func TestMLDSASign_StackDepthWithinBand(t *testing.T) {
	const margin = 12 << 10
	for _, params := range mldsaAllParams {
		t.Run(params.String(), func(t *testing.T) {
			k, seed := mldsaProbeSigner(t, params)
			maxSign := 0
			for i := range 16 {
				_, d := mldsaStackProbe(t, func() { bareSign(t, k, []byte{byte(i)}) })
				maxSign = max(maxSign, d)
			}
			_, expand := mldsaStackProbe(t, func() {
				if _, err := mldsa.NewPrivateKey(params, seed); err != nil {
					t.Error(err)
				}
			})
			t.Logf("%s: sign reaches %d bytes (%.1f KiB), expansion %d bytes (%.1f KiB); band %d KiB",
				params, maxSign, float64(maxSign)/1024, expand, float64(expand)/1024, mldsaStackBand>>10)
			if maxSign == 0 || expand == 0 {
				t.Fatal("the probe saw no stack use: it is not measuring")
			}
			if maxSign+margin > mldsaStackBand || expand+margin > mldsaStackBand {
				t.Fatalf("ML-DSA now writes %d bytes of stack below its caller; mldsaStackBand (%d) must cover it with a %d-byte margin", max(maxSign, expand), mldsaStackBand, margin)
			}
		})
	}
}

// TestMLDSASign_LeavesNoStackResidue signs with the body of MLDSASigner.Sign and then
// reads the dead stack below: every byte the signature's frames used, down
// to mldsaStackBand, must be zero (or still the paint, where nothing went).
// That covers the per-signature secrets, which no pattern could name — the
// masking vector y, from which one signature gives s1 away, c·s1, c·s2, w
// and the nonce state — and the key's own words. The control signs the same
// way under the core's Scrub window alone, whose legacy band is 32 KiB; on a
// build where that band is all there is, the control must find bytes left
// below it, which is both the reason Sign wipes a wider band and the proof
// that this scan sees them. On a runtimesecret build the runtime erases the
// stack and the control is only logged.
func TestMLDSASign_LeavesNoStackResidue(t *testing.T) {
	for _, params := range mldsaAllParams {
		t.Run(params.String(), func(t *testing.T) {
			k, _ := mldsaProbeSigner(t, params)

			var control int
			for i := range 4 {
				snap, _ := mldsaStackProbe(t, func() {
					_ = secmem.ScrubErr(func() error {
						bareSign(t, k, []byte{byte(i)})
						return nil
					})
				})
				control = max(control, mldsaDeepResidue(snap))
			}

			var left int
			var where string
			for i := range 8 {
				snap, _ := mldsaStackProbe(t, func() {
					// The body of Sign, on this goroutine: Sign itself runs
					// it on another, whose stack no probe here could read.
					if err := secmem.ScrubErr(func() error {
						_, err := k.signHere([]byte{byte(i)}, nil)
						return err
					}); err != nil {
						t.Error(err)
					}
				})
				if n := mldsaDeepResidue(snap); n > left {
					left, where = n, mldsaResidueWhere(snap)
				}
			}
			if where != "" {
				t.Logf("%s: left at (depth below the probe: bytes) %s", params, where)
			}
			t.Logf("%s: %d bytes left on the dead stack after Sign; %d under Scrub alone", params, left, control)
			if left > 0 {
				t.Errorf("%s: MLDSASigner.Sign left %d non-zero bytes on the dead stack between %d and %d bytes below its caller", params, left, mldsaProbeSkip, mldsaStackBand)
			}
			if !secmem.RuntimeSecretActive() && secmem.Probe().FrameScrub && control == 0 {
				t.Errorf("%s: under Scrub alone the sign left nothing below its 32 KiB band; either the standard library's sign got shallower (and mldsaStackBand is due a re-measure) or this scan is blind", params)
			}
		})
	}
}

// mldsaFrameAddr is an address in its caller's stack, to tell whether the
// stack moved between two calls from one frame.
//
//go:noinline
func mldsaFrameAddr() uintptr {
	var b byte
	//nolint:gosec // G103: an address, compared and never dereferenced.
	return uintptr(unsafe.Pointer(&b))
}

// mldsaMoves grows the stack to the signing band, as the entry wipe does,
// then forces collections from a shallow frame — the state between the
// standard library's return and the exit wipe, when the secrets are dead
// stack and the least of it is in use — and reports whether the stack moved.
func mldsaMoves() bool {
	wipeMLDSAStackBand()
	before := mldsaFrameAddr()
	for range 4 {
		runtime.GC()
	}
	return mldsaFrameAddr() != before
}

// TestMLDSA_StackStaysPut: the collector does not shrink the stack runMLDSA
// provides, which would free the signature's secrets unwiped. The control is
// the same work on a goroutine without the held frame, which must be moved:
// if it is not, the collections shrink nothing and the test proves nothing.
func TestMLDSA_StackStaysPut(t *testing.T) {
	if secmem.RuntimeSecretActive() {
		t.Skip("the runtime erases the stacks it moves a secret window off")
	}
	control := make(chan bool)
	go func() { control <- mldsaMoves() }()
	if !<-control {
		t.Fatal("a stack with nothing held on it did not shrink under a forced collection: this test is not measuring")
	}
	for range 8 {
		var moved bool
		if err := runMLDSA(func() error { moved = mldsaMoves(); return nil }); err != nil {
			t.Fatal(err)
		}
		if moved {
			t.Fatal("the collector moved the signing stack: mldsaStackHold no longer keeps a quarter of it in use")
		}
	}
}

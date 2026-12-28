//go:build !race

package secmem

import (
	"testing"

	"github.com/deadpoets/secmem/internal/regprobe"
)

// TestClearGPRegs proves the 386 clear reaches BX, CX, DX, SI, DI and BP. AX
// carries the probe's pointer and is not observed; clearGPRegs zeroes it with
// the rest.
//
// It calls the clear directly, between a fill and a dump. The proof the other
// architectures use, runGPClearProof, needs a planted word to survive a whole
// window without the clear, and with six registers none does: the code that
// closes the window uses them all. TestBorrowPaths_ClearRegistersOnReturn has
// the same clear at the end of the shorter paths, where planted words do survive.
func TestClearGPRegs(t *testing.T) {
	p := archRegProbe()
	p.plant()
	p.fillGP()
	if _, gp := p.survivors(); len(gp) < 3 {
		t.Fatalf("control: only %v read back straight after the fill; the probe cannot observe the registers", gp)
	}
	p.fillGP()
	clearGPRegs()
	if _, gp := p.survivors(); len(gp) != 0 {
		t.Errorf("%v still hold their planted words after clearGPRegs", gp)
	}
}

// archRegProbe is the 386 probe for borrow_regclear_test.go: X0–X7 and the
// general-purpose registers FillGP reaches.
func archRegProbe() *regProbe {
	var vp, vg [128]byte
	var gp, gg [24]byte
	return &regProbe{
		vPlanted: vp[:], vGot: vg[:],
		fillV: func() { regprobe.FillXMM(&vp) }, dumpV: func() { regprobe.DumpXMM(&vg) },
		gpPlanted: gp[:], gpGot: gg[:],
		gpNames: []string{"BX", "CX", "DX", "SI", "DI", "BP"},
		fillGP:  func() { regprobe.FillGP(&gp) }, dumpGP: func() { regprobe.DumpGP(&gg) },
	}
}

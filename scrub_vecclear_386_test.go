package secmem

import (
	"testing"

	"golang.org/x/sys/cpu"

	"github.com/deadpoets/secmem/internal/regprobe"
)

// TestScrub_ClearsVectorRegisters proves the 386 clear reaches X0–X7. See
// runVecClearProof for the method. No 386 vector register holds a fixed value
// under the Go ABI, so all 128 bytes are fillable.
func TestScrub_ClearsVectorRegisters(t *testing.T) {
	if !cpu.X86.HasSSE2 {
		t.Skip("no SSE2: there are no vector registers on this CPU")
	}
	t.Logf("386 clear path: AVX=%v (VZEROALL)", cpu.X86.HasAVX)
	var p, got [128]byte
	runVecClearProof(t, p[:], got[:],
		func() { regprobe.FillXMM(&p) },
		func() { regprobe.DumpXMM(&got) },
		128)
}

package secmem

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// TestProbe_BuildIdentity verifies Probe stamps the report with the running
// build's GOOS/GOARCH and that RuntimeSecret agrees with RuntimeSecretActive.
func TestProbe_BuildIdentity(t *testing.T) {
	t.Parallel()
	c := Probe()
	if c.GOOS != runtime.GOOS || c.GOARCH != runtime.GOARCH {
		t.Fatalf("Probe identity = %s/%s, want %s/%s", c.GOOS, c.GOARCH, runtime.GOOS, runtime.GOARCH)
	}
	if c.RuntimeSecret != RuntimeSecretActive() {
		t.Errorf("Probe().RuntimeSecret = %v, want RuntimeSecretActive() = %v", c.RuntimeSecret, RuntimeSecretActive())
	}
}

// TestProbe_SupportedPlatform pins the floor on linux/darwin/windows: the
// probe allocation must be off-heap, locked, and not the insecure fallback.
func TestProbe_SupportedPlatform(t *testing.T) {
	t.Parallel()
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
	default:
		t.Skipf("stub platform %s: no off-heap guarantee to pin", runtime.GOOS)
	}
	c := Probe()
	if !c.OffHeap {
		// Probe reports a refused allocation as no protection at all, so with
		// the lock budget spent it reads like a stub platform. Tell the two
		// apart by asking for a buffer directly.
		if b, err := NewEmptyBuffer(1); err != nil {
			skipIfLockRefused(t, err)
		} else {
			_ = b.Destroy()
		}
		t.Error("Probe().OffHeap = false on a supported platform")
	}
	if !c.Mlocked {
		t.Error("Probe().Mlocked = false on a supported platform")
	}
	if !c.GuardPages {
		t.Error("Probe().GuardPages = false on a supported platform")
	}
	if c.Insecure {
		t.Error("Probe().Insecure = true on a supported platform")
	}
	if runtime.GOOS != "linux" && c.MemfdSecret {
		t.Errorf("Probe().MemfdSecret = true on %s — memfd_secret is Linux-only", runtime.GOOS)
	}
}

// TestBufferCapabilities_MatchesAllocation verifies the per-buffer report:
// a real buffer reports its actual backing, and the process-wide fields agree
// with Probe.
func TestBufferCapabilities_MatchesAllocation(t *testing.T) {
	t.Parallel()
	buf, err := NewBuffer([]byte("capability-probe-secret"))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()

	c := buf.Capabilities()
	p := Probe()
	if c.GOOS != p.GOOS || c.GOARCH != p.GOARCH {
		t.Errorf("buffer identity %s/%s != probe identity %s/%s", c.GOOS, c.GOARCH, p.GOOS, p.GOARCH)
	}
	if c.OffHeap && !p.OffHeap {
		// Probe makes an allocation of its own and reports a refusal as no
		// protection. With this buffer holding the last of the lock budget
		// that is the budget speaking, not a disagreement about the backing.
		if probe, err := NewEmptyBuffer(1); err != nil {
			skipIfLockRefused(t, err)
		} else {
			_ = probe.Destroy()
		}
	}
	if c.OffHeap != p.OffHeap || c.Mlocked != p.Mlocked || c.Insecure != p.Insecure {
		t.Errorf("buffer backing (offheap=%v mlock=%v insecure=%v) diverges from probe (offheap=%v mlock=%v insecure=%v)",
			c.OffHeap, c.Mlocked, c.Insecure, p.OffHeap, p.Mlocked, p.Insecure)
	}
	if c.FlushedWipe != p.FlushedWipe || c.RuntimeSecret != p.RuntimeSecret {
		t.Error("process-wide fields differ between buffer report and probe")
	}
}

// TestBufferCapabilities_SurvivesDestroy verifies the report describes how the
// buffer WAS backed — it does not change when the buffer is destroyed.
func TestBufferCapabilities_SurvivesDestroy(t *testing.T) {
	t.Parallel()
	buf, err := NewBuffer([]byte("destroyed-caps"))
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	before := buf.Capabilities()
	if err := buf.Destroy(); err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("Destroy: %v", err)
	}
	if after := buf.Capabilities(); after != before {
		t.Errorf("Capabilities changed across Destroy: before %+v, after %+v", before, after)
	}
}

// TestCapabilities_NilReceivers verifies the no-panic rule: nil buffer and
// arena receivers report a fully degraded posture instead of panicking.
func TestCapabilities_NilReceivers(t *testing.T) {
	t.Parallel()
	var buf *SecureBuffer
	var arena *SecureArena
	for _, c := range []Capabilities{buf.Capabilities(), arena.Capabilities()} {
		if c.OffHeap || c.Mlocked || c.MemfdSecret || c.NoDump || c.NoFork {
			t.Errorf("nil receiver reported protections in force: %+v", c)
		}
		if c.GOOS != runtime.GOOS {
			t.Errorf("nil receiver lost build identity: %q", c.GOOS)
		}
	}
}

// TestWithoutMemfdSecret_NeverMemfd pins the option's contract on every
// constructor that takes it: the allocation never uses memfd_secret. Checked
// on all platforms (MemfdSecret is false off Linux regardless).
func TestWithoutMemfdSecret_NeverMemfd(t *testing.T) {
	if !platformHasSecureMemory {
		t.Skip("no secure memory on this platform")
	}
	buf, err := NewBuffer([]byte("syscall-safe"), WithoutMemfdSecret())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewBuffer: %v", err)
	}
	defer func() { _ = buf.Destroy() }()
	empty, err := NewEmptyBuffer(32, WithoutMemfdSecret())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewEmptyBuffer: %v", err)
	}
	defer func() { _ = empty.Destroy() }()
	arena, err := NewArena(32, 4, WithoutMemfdSecret())
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewArena: %v", err)
	}
	defer func() { _ = arena.Destroy() }()
	for name, c := range map[string]Capabilities{
		"NewBuffer": buf.Capabilities(), "NewEmptyBuffer": empty.Capabilities(), "NewArena": arena.Capabilities(),
	} {
		if c.MemfdSecret {
			t.Errorf("%s(WithoutMemfdSecret) reported MemfdSecret = true; it must allocate via MAP_ANON only", name)
		}
	}
}

// TestArenaCapabilities_MatchesBuffer verifies the arena reports the build
// identity and, on linux, darwin and windows, a slab that is off-heap, locked
// and not the insecure fallback — the floor TestProbe_SupportedPlatform pins
// for a buffer.
func TestArenaCapabilities_MatchesBuffer(t *testing.T) {
	t.Parallel()
	arena, err := NewArena(64, 4)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("NewArena: %v", err)
	}
	defer func() { _ = arena.Destroy() }()

	c := arena.Capabilities()
	if c.GOOS != runtime.GOOS || c.GOARCH != runtime.GOARCH {
		t.Errorf("arena identity = %s/%s, want %s/%s", c.GOOS, c.GOARCH, runtime.GOOS, runtime.GOARCH)
	}
	switch runtime.GOOS {
	case "linux", "darwin", "windows":
		if !c.OffHeap || !c.Mlocked || c.Insecure {
			t.Errorf("arena slab not reported as protected on a supported platform: %+v", c)
		}
	}
}

// TestCapabilities_Warnings verifies the degradation report: a fully degraded
// posture warns, starting with the insecure heap, and a fully protected
// posture warns about nothing.
func TestCapabilities_Warnings(t *testing.T) {
	t.Parallel()

	degraded := Capabilities{GOOS: "plan9", GOARCH: "mips", Insecure: true}
	w := degraded.Warnings()
	if len(w) == 0 {
		t.Fatal("fully degraded Capabilities produced no warnings")
	}
	if !strings.Contains(w[0], "INSECURE") {
		t.Errorf("first warning must lead with the insecure heap fallback, got %q", w[0])
	}

	full := Capabilities{
		GOOS: "linux", GOARCH: "amd64",
		OffHeap: true, Mlocked: true, MemfdSecret: true,
		NoDump: true, NoFork: true,
		FlushedWipe: true, RuntimeSecret: true, GuardPages: true,
		FrameScrub: true, AsyncPreemptSuppressed: true, VectorRegisterClear: true,
		GPRegisterClear: true, DestroyQuarantine: true,
	}
	if w := full.Warnings(); len(w) != 0 {
		t.Errorf("fully protected Capabilities still warned: %q", w)
	}
}

// TestCapabilities_VectorClearWarning pins the vector-clear warning to the gap
// it names: it fires only when neither the vector clear nor runtime/secret
// covers the register file, since runtime/secret erases registers itself.
func TestCapabilities_VectorClearWarning(t *testing.T) {
	t.Parallel()
	const want = "vector registers not cleared"
	has := func(c Capabilities) bool {
		for _, w := range c.Warnings() {
			if strings.Contains(w, want) {
				return true
			}
		}
		return false
	}
	if !has(Capabilities{}) {
		t.Error("no vector clear and no runtime/secret: warning missing")
	}
	if has(Capabilities{VectorRegisterClear: true}) {
		t.Error("vector clear in force: warning must not fire")
	}
	if has(Capabilities{RuntimeSecret: true}) {
		t.Error("runtime/secret in force: warning must not fire, it erases registers itself")
	}
}

// TestProbe_VectorClearMatchesArchitecture verifies the reported flag is the
// build's truth: the clear is real assembly on amd64, arm64 and 386 and a no-op
// everywhere else, and String carries it as vector-clear.
func TestProbe_VectorClearMatchesArchitecture(t *testing.T) {
	t.Parallel()
	c := Probe()
	want := runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" || runtime.GOARCH == "386"
	if c.VectorRegisterClear != want {
		t.Errorf("Probe().VectorRegisterClear = %v on %s, want %v", c.VectorRegisterClear, runtime.GOARCH, want)
	}
	if !strings.Contains(c.String(), "vector-clear") {
		t.Errorf("String() = %q does not carry the vector-clear flag", c.String())
	}
}

// TestCapabilities_String verifies the one-line summary carries the build
// identity, the in-force list, and the missing list.
func TestCapabilities_String(t *testing.T) {
	t.Parallel()
	c := Capabilities{GOOS: "linux", GOARCH: "amd64", OffHeap: true, Mlocked: true}
	s := c.String()
	for _, want := range []string{"linux/amd64", "off-heap", "mlock", "missing:"} {
		if !strings.Contains(s, want) {
			t.Errorf("String() = %q, missing %q", s, want)
		}
	}
	if strings.Contains(s, "INSECURE") {
		t.Errorf("String() = %q claims INSECURE for an off-heap report", s)
	}

	insecure := Capabilities{GOOS: "plan9", GOARCH: "mips", Insecure: true}
	if s := insecure.String(); !strings.Contains(s, "INSECURE") {
		t.Errorf("String() = %q must flag the insecure fallback", s)
	}
}

// runtime-secret is chosen at build time. Among the missing protections it
// reads as a fault of the machine the program runs on.
func TestCapabilities_RuntimeSecretIsABuildChoice(t *testing.T) {
	t.Parallel()
	all := Capabilities{
		GOOS: "linux", GOARCH: "amd64",
		OffHeap: true, Mlocked: true, MemfdSecret: true, NoDump: true, NoFork: true,
		FlushedWipe: true, RuntimeSecret: true, FrameScrub: true, AsyncPreemptSuppressed: true,
		VectorRegisterClear: true, GPRegisterClear: true, GuardPages: true, DestroyQuarantine: true,
	}
	const before = "linux/amd64 [off-heap mlock memfd_secret no-dump no-fork wipe+flush "
	const after = "frame-scrub preempt-suppress vector-clear gp-clear guard-pages destroy-quarantine]"
	off := all
	off.RuntimeSecret = false
	fallback := off
	fallback.MemfdSecret = false
	for _, tc := range []struct {
		name string
		c    Capabilities
		want string
	}{
		{"built with it", all, before + "runtime-secret " + after},
		{"built without it", off, before + after + " not-built:[runtime-secret]"},
		{"and something missing", fallback, strings.Replace(before, "memfd_secret ", "", 1) + after + " missing:[memfd_secret] not-built:[runtime-secret]"},
	} {
		if got := tc.c.String(); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, got, tc.want)
		}
	}
	if w := off.Warnings(); len(w) != 1 || !strings.HasPrefix(w[0], "runtime/secret erasure inactive") || !strings.Contains(w[0], "build choice") {
		t.Errorf("Warnings() = %q, want the runtime/secret line alone, naming a build choice", w)
	}
}

// The godoc tells readers how to print the fields: %+v alone gives String.
func TestCapabilities_PrintingTheFields(t *testing.T) {
	t.Parallel()
	c := Capabilities{GOOS: "linux", GOARCH: "amd64", NoDump: true}
	if got := fmt.Sprintf("%+v", c); got != c.String() {
		t.Errorf("%%+v prints %q, not String()", got)
	}
	type fields Capabilities
	if got := fmt.Sprintf("%+v", fields(c)); !strings.Contains(got, "NoDump:true") || !strings.Contains(got, "ProbeErr:<nil>") {
		t.Errorf("a converted value does not print its fields: %s", got)
	}
}

// TestWarnings_WindowsPagefile: locked pages stay out of the pagefile, so an
// ordinary Windows report says nothing about it. A closed-at-rest page has
// lost its lock and holds plaintext, so that report must.
func TestWarnings_WindowsPagefile(t *testing.T) {
	t.Parallel()
	pagefile := func(c Capabilities) bool {
		return strings.Contains(strings.Join(c.Warnings(), "\n"), "pagefile")
	}
	c := Capabilities{GOOS: "windows", GOARCH: "amd64", OffHeap: true, Mlocked: true}
	if pagefile(c) {
		t.Errorf("a locked Windows buffer warns about the pagefile: %q", c.Warnings())
	}
	c.ClosedAtRest = true
	if !pagefile(c) {
		t.Errorf("a closed-at-rest Windows buffer does not warn about the pagefile: %q", c.Warnings())
	}
	c.GOOS = "linux"
	if pagefile(c) {
		t.Errorf("closed at rest keeps its lock on Linux, but warns about the pagefile: %q", c.Warnings())
	}
}

// TestWarnings_NoKernelIsolation: the line covers hibernation everywhere, and
// names memfd_secret and its boot option only where the kernel can have it.
func TestWarnings_NoKernelIsolation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		goos, goarch string
		canHave      bool
	}{
		{"linux", "amd64", true}, {"linux", "arm64", true},
		{"linux", "386", false}, {"linux", "riscv64", false},
		{"darwin", "arm64", false}, {"windows", "amd64", false}, {"js", "wasm", false},
	} {
		c := Capabilities{GOOS: tc.goos, GOARCH: tc.goarch, OffHeap: true, Mlocked: true}
		all := strings.Join(c.Warnings(), "\n")
		if !strings.Contains(all, "no kernel isolation") || !strings.Contains(all, "hibernation") {
			t.Errorf("%s/%s: the isolation line is missing or omits hibernation: %q", tc.goos, tc.goarch, all)
		}
		if got := strings.Contains(all, "memfd_secret"); got != tc.canHave {
			t.Errorf("%s/%s: names memfd_secret = %v, want %v: %q", tc.goos, tc.goarch, got, tc.canHave, all)
		}
		if got := strings.Contains(all, "secretmem.enable=y"); got != tc.canHave {
			t.Errorf("%s/%s: names the boot option = %v, want %v: %q", tc.goos, tc.goarch, got, tc.canHave, all)
		}
		c.MemfdSecret = true
		if all := strings.Join(c.Warnings(), "\n"); strings.Contains(all, "hibernation") || strings.Contains(all, "secretmem.enable") {
			t.Errorf("%s/%s: isolated memory still warns: %q", tc.goos, tc.goarch, all)
		}
	}
}

// TestWarnings_SayNothingUntrue keeps two false statements out of the report.
// Windows has no fork, so a Windows report must not warn about fork
// inheritance; and the Go collector does not move heap objects, so the heap
// line must not say that it copies secrets.
func TestWarnings_SayNothingUntrue(t *testing.T) {
	for _, w := range (Capabilities{GOOS: "windows", GOARCH: "amd64", OffHeap: true, Mlocked: true}).Warnings() {
		if strings.Contains(w, "fork") {
			t.Errorf("Windows report warns about fork inheritance: %q", w)
		}
	}
	forkWarned := false
	for _, w := range (Capabilities{GOOS: "linux", GOARCH: "amd64", OffHeap: true, Mlocked: true}).Warnings() {
		forkWarned = forkWarned || strings.Contains(w, "fork")
	}
	if !forkWarned {
		t.Error("a Linux report without MADV_DONTFORK no longer warns about fork inheritance")
	}
	for _, w := range (Capabilities{GOOS: "plan9", GOARCH: "amd64"}).Warnings() {
		if strings.Contains(w, "GC may copy") {
			t.Errorf("heap warning claims the collector copies secrets: %q", w)
		}
	}
}

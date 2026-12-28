// capabilities.go implements honest capability reporting: the Capabilities
// struct, the Probe() startup preflight, and the per-allocation plumbing that
// feeds SecureBuffer.Capabilities() and SecureArena.Capabilities().
//
// Probe() reports what THIS platform can do; the per-object methods report
// what a specific allocation ACTUALLY got. The two can differ: memfd_secret
// can fail for one allocation (over the lock budget, for example) and fall
// through to mmap+mlock, so the per-buffer value is the honest one.

package secmem

import (
	"runtime"
	"strings"
)

// Capabilities describes which memory protections are in force, either for
// the platform as a whole ([Probe]) or for one specific allocation
// ([SecureBuffer.Capabilities], [SecureArena.Capabilities]).
//
// Every field is stated per the platform guarantee matrix in README.md. A
// false field is not an error — it is the truth about what
// this build, kernel, and allocation provide. Use [Capabilities.Warnings] to
// enumerate the protections NOT in force.
//
// The bool fields are the machine-readable form: a deployment that needs a
// protection tests its field (if !c.NoDump). The texts of String and Warnings
// are for people and can change between releases. Every fmt verb that prints a
// Capabilities as a whole, %+v included, prints String. To see the fields,
// convert to a type of your own, which has no String method:
//
//	type fields secmem.Capabilities
//	fmt.Printf("%+v\n", fields(secmem.Probe()))
type Capabilities struct {
	// GOOS and GOARCH identify the build this report describes.
	GOOS, GOARCH string

	// OffHeap reports that the memory lives outside the Go heap (mmap or
	// VirtualAlloc, not make([]byte)) — the GC never scans it or recycles it
	// unzeroed, and its pages can be locked, guarded and protected.
	OffHeap bool

	// Mlocked reports that the pages are locked against paging: mlock, or
	// memfd_secret's kernel-enforced equivalent, keeps them off the swap
	// device. On Windows the mechanism is VirtualLock, which Microsoft
	// documents as keeping the pages out of the pagefile while they are
	// locked, including when every thread of the process is blocked; it makes
	// no such promise for a suspended process.
	//
	// This describes a buffer that is in use. On Windows a page made
	// inaccessible loses its lock: a sealed buffer's page is then pageable
	// ciphertext, and a [WithClosedAtRest] buffer's page, while closed, is
	// pageable PLAINTEXT, which Warnings reports. And no lock prevents
	// hibernation or a virtual machine snapshot from copying RAM to disk.
	Mlocked bool

	// MemfdSecret reports kernel isolation: the pages are invisible to
	// /proc/<pid>/mem, ptrace, and other readers of process memory.
	// Linux amd64/arm64 only, kernel 5.14+ with CONFIG_SECRETMEM; before 6.5
	// it also has to be switched on with the boot option secretmem.enable=y,
	// and on arm64 the kernel needs rodata=full or equivalent (see
	// docs/kernels.md). It can fail per-allocation.
	MemfdSecret bool

	// NoDump reports the allocation is excluded from crash dumps: on Linux,
	// MADV_DONTDUMP took effect or the memory is memfd_secret-backed; on
	// Windows, WerRegisterExcludedMemoryBlock succeeded — which covers
	// WER-generated dumps only (a debugger-driven dump still captures the
	// pages; Seal's cipher covers the dormant window there). Process-wide
	// exclusion ([HardenProcess], [DisableCoreDumps]) is NOT reflected here.
	NoDump bool

	// NoFork reports MADV_DONTFORK took effect: forked children do not
	// inherit the mapping. A child forked in the instant between the mapping
	// and that call does. On the memfd_secret tier it then shares the pages, and
	// reads what is written to them later, until it execs or exits. That takes
	// C code that forks while a buffer is being allocated and does not exec;
	// os/exec always does.
	NoFork bool

	// FlushedWipe reports the destroy-time wipe is architecture assembly
	// with a cache-line flush (amd64 CLFLUSH/CLFLUSHOPT, arm64 DC CIVAC).
	// When false the wipe is a store loop without a flush: every core sees the
	// zeros, but the old contents can stay in DRAM until the cache writes the
	// zeros back.
	FlushedWipe bool

	// RuntimeSecret reports that runtime/secret erasure is active
	// (GOEXPERIMENT=runtimesecret on a supported platform): [Scrub] erases
	// the registers and stack its callback's call tree used, and its heap
	// allocations once the garbage collector finds them unreachable.
	// When false, Scrub falls back to the layers reported by FrameScrub,
	// VectorRegisterClear and GPRegisterClear. It is what
	// [RuntimeSecretActive] reports. It depends on how the program was built and
	// not on the machine it runs on, so String lists it as not-built when off.
	RuntimeSecret bool

	// FrameScrub reports that [Scrub]'s wipe of a fixed-size stack band is real
	// assembly on this architecture (amd64, arm64, 386) rather than the no-op stub.
	// It does not mean that every frame of a deep call tree is covered: see
	// [Scrub] for the size of the band. When false,
	// Scrub reserves no headroom and erases no stack residue; only the
	// runtime/secret path (see RuntimeSecret) covers the stack at all.
	//
	// When RuntimeSecret is also true the frame burn is not what runs —
	// runtime/secret supersedes it and covers the stack more thoroughly — so
	// read this as architecture support for the fallback path, not as a claim
	// about which routine executed.
	FrameScrub bool

	// AsyncPreemptSuppressed reports that [Scrub] blocks Go's preemption signal
	// for the duration of its window, so runtime.asyncPreempt cannot save the
	// registers (general-purpose ones to the stack, vector ones to buffers of
	// the runtime) at an arbitrary instruction. Linux only: Windows preemption
	// rewrites the thread context instead of signalling, and x/sys/unix exposes
	// no PthreadSigmask on Darwin.
	//
	// It does NOT claim immunity from every copy — cooperative preemption at a
	// call boundary, and other signals the process handles, are unaffected. See
	// [Scrub].
	AsyncPreemptSuppressed bool

	// VectorRegisterClear reports that [Scrub] zeroes the vector register file
	// (X0–X15 at full YMM/ZMM width plus Z16–Z31 under AVX-512 on amd64; V0–V31
	// on arm64; X0–X7 at full width on 386) on the thread that ran its callback, as the first thing after
	// the callback returns. Vectorised crypto keeps its working state there and
	// nothing else in the process ever clears it. Real assembly on amd64,
	// arm64 and 386, proven by a register-dump test; a no-op elsewhere. When false and
	// RuntimeSecret is also false, residue in the vector file outlives the
	// window.
	//
	// General-purpose registers are reported separately, by GPRegisterClear.
	VectorRegisterClear bool

	// GPRegisterClear reports that [Scrub] zeroes every general-purpose
	// register a callee may clobber under the Go ABI (all but the stack
	// pointer, frame pointer, g, and on arm64 the platform and link registers)
	// on the thread that ran its callback, right after the vector clear.
	// Scalar code and short copies leave secrets there, and an asynchronous
	// preemption on the thread soon afterwards would save them onto a goroutine
	// stack outside the window. Real assembly on amd64, arm64 and 386, proven
	// by a register-dump test; a no-op elsewhere. When false and RuntimeSecret is
	// also false, that residue outlives the window.
	GPRegisterClear bool

	// GuardPages reports PROT_NONE guard pages bracket the mapping so a
	// linear over/under-flow traps (SIGSEGV / access violation) instead of
	// silently touching adjacent memory. A memory-safety bug-catcher, not a
	// secrecy mechanism. False only for the insecure heap fallback, and in a
	// [Probe] report whose allocation was refused.
	GuardPages bool

	// Insecure reports the memory is plain heap — NO protection is in force.
	// True only on platforms with no lockable off-heap memory.
	Insecure bool

	// UnauthenticatedSeal reports that this buffer was constructed with
	// [WithUnauthenticatedSeal]: [SecureBuffer.Seal] does not encrypt the
	// dormant bytes, except with CryptProtectMemory on Windows, and takes no
	// keyed tag over them, so a bit flipped while sealed is not detected. False
	// by default, for [Probe], and for a [SecureArena], which has no Seal.
	UnauthenticatedSeal bool

	// ClosedAtRest reports that this buffer was built with [WithClosedAtRest]:
	// its pages are no-access except while a borrow or an access method is
	// using it. An opt-in, so its absence is not a degradation and produces no
	// warning. Always false in a [Probe] report and for an arena.
	ClosedAtRest bool

	// DestroyQuarantine reports that a destroyed region is kept for a while
	// as a no-access reservation instead of being unmapped at once, so a
	// slice wrongly retained past Destroy faults rather than aliasing the
	// next allocation. Implemented on Linux and Windows; bounded by
	// [SetQuarantineLimits], and false when those limits are zero: unlike
	// the allocation facts above, it reflects the limits at the time of the
	// call. Also false for a region too large for [QuarantineLimits].Bytes to
	// hold, which is unmapped at once. Like GuardPages it is a memory-safety
	// bug-catcher, not a secrecy mechanism.
	DestroyQuarantine bool

	// ProbeErr is set only in a report from [Probe], and only when the
	// allocation Probe makes was refused: it is the error a constructor
	// called at that moment would have returned, typically the operating
	// system declining to lock memory. Every per-allocation field above is
	// then false because nothing was allocated, not because an allocation
	// lacks the protection: the library placed no secret anywhere.
	// [Capabilities.Warnings] and [Capabilities.String] say so instead of
	// listing protections as missing. It is nil in every report about a
	// buffer or arena that exists.
	ProbeErr error
}

// allocInfo records which protections one specific allocation actually
// received. Platform allocSecretMem/allocMapAnon implementations fill it at
// allocation time; constructors store it for Capabilities().
type allocInfo struct {
	offHeap     bool
	mlocked     bool
	memfdSecret bool
	noDump      bool
	noFork      bool
	guardPages  bool
	insecure    bool

	// unauthenticatedSeal is not an allocation fact but a construction-time
	// choice (WithUnauthenticatedSeal); it rides here because this is what
	// Capabilities reads.
	unauthenticatedSeal bool

	// reserved is the size of the whole reservation, guard pages included. Set
	// by whoever calls the allocator; the quarantine's byte limit is compared
	// with it.
	reserved uint64

	// closedAtRest is not the allocator's to report: newSecureBuffer sets it
	// when the buffer was built with WithClosedAtRest.
	closedAtRest bool
}

// capsFromAlloc composes a Capabilities report from a specific allocation's
// facts plus the process-wide facts (build identity, wipe class, scrub layer).
func capsFromAlloc(info allocInfo) Capabilities {
	return Capabilities{
		GOOS:          runtime.GOOS,
		GOARCH:        runtime.GOARCH,
		OffHeap:       info.offHeap,
		Mlocked:       info.mlocked,
		MemfdSecret:   info.memfdSecret,
		NoDump:        info.noDump,
		NoFork:        info.noFork,
		FlushedWipe:   archWipeFlushed,
		RuntimeSecret: RuntimeSecretActive(),

		FrameScrub:             archFrameScrub,
		AsyncPreemptSuppressed: asyncPreemptSuppressionInForce(),
		VectorRegisterClear:    archVectorClear,
		GPRegisterClear:        archGPClear,

		GuardPages: info.guardPages,
		Insecure:   info.insecure,

		UnauthenticatedSeal: info.unauthenticatedSeal,
		ClosedAtRest:        info.closedAtRest,
		DestroyQuarantine:   info.guardPages && quarantineAdmits(info.reserved),
	}
}

// Probe reports what this platform can do, by performing one real one-byte
// allocation through the same path the constructors use and reporting what it
// received. Call it once at startup to log or gate on the protections in
// force; per-allocation truth is [SecureBuffer.Capabilities].
//
// Probe is not cached: it reflects the kernel and limits at the moment of the
// call. On a platform with no lockable off-heap memory the probe allocation
// succeeds on the Go heap and the report has Insecure set (the probe is a
// report, not an opt-in to [WithInsecureFallback]).
//
// If the probe allocation is refused, ProbeErr carries the error and every
// per-allocation field (OffHeap, Mlocked, MemfdSecret, NoDump, NoFork,
// GuardPages, DestroyQuarantine) is false, while the process-wide fields
// (FlushedWipe, RuntimeSecret, FrameScrub, AsyncPreemptSuppressed,
// VectorRegisterClear, GPRegisterClear) are still reported. That is what a
// process started with no lock budget gets, and what one that has spent its
// budget gets, with every existing buffer still locked and guarded. It does
// not mean secrets are unprotected: a constructor returns the same error and
// allocates nothing. Gate startup on ProbeErr before reading the other
// fields, and use [SecureBuffer.Capabilities] for the truth about a buffer
// you hold.
func Probe() Capabilities {
	return probeWith(allocSecretMem)
}

// probeWith is Probe over a given allocator, so a test can refuse the
// allocation without exhausting the host's lock budget.
func probeWith(alloc func(int) (secRegion, []byte, allocInfo, error)) Capabilities {
	region, _, info, err := alloc(1)
	if err != nil {
		c := capsFromAlloc(allocInfo{})
		c.ProbeErr = err
		return c
	}
	info.reserved = uint64(len(region.outer))
	secureWipeSlice(region.inner)
	_ = freeSecretMem(region)
	return capsFromAlloc(info)
}

// Warnings returns a human-readable line for every default protection NOT in
// force, and for the [WithUnauthenticatedSeal] opt-out, roughly most severe
// first. An empty slice means none is missing; it says nothing about the opt-in
// ones ([WithClosedAtRest], [HardenProcess]) being absent, nor that the secret is safe from
// everything (see docs/threat-model.md). Intended for startup logging:
//
//	for _, w := range secmem.Probe().Warnings() {
//	    slog.Warn("secmem", "degradation", w)
//	}
func (c Capabilities) Warnings() []string {
	var w []string
	if c.ProbeErr != nil {
		// Nothing was allocated, so there is no allocation to find wanting:
		// say that, and below only what holds for the process as a whole.
		w = append(w, "REFUSED: no secure memory could be allocated ("+c.ProbeErr.Error()+") — constructors return this error and place nothing on unprotected memory")
	}
	alloc := c.ProbeErr == nil // the per-allocation fields describe something
	if c.Insecure {
		w = append(w, "INSECURE: plain heap fallback — no memory protection is in force at all")
	}
	if alloc && !c.OffHeap && !c.Insecure {
		w = append(w, "memory is on the Go heap — not locked, not excluded from dumps, and not wiped when the collector frees it")
	}
	if !alloc {
		// no pages to lock or leave unlocked
	} else if !c.Mlocked {
		w = append(w, "pages are not locked — secrets may be written to the swap device")
	} else if c.ClosedAtRest && c.GOOS == "windows" {
		// The lock is lost with the access (see Mlocked). A sealed buffer
		// loses it too, but its page holds ciphertext.
		w = append(w, "closed at rest on Windows — the page is unlocked between uses, so its plaintext may be written to the pagefile")
	}
	if alloc && !c.MemfdSecret {
		// Hibernation shares this line because it shares the cause: Linux
		// refuses to hibernate while memfd_secret memory exists, and nothing
		// refuses it for any other memory.
		line, hint := "no kernel isolation", ""
		if c.GOOS == "linux" && (c.GOARCH == "amd64" || c.GOARCH == "arm64") {
			// ENOSYS is the same for "compiled out" and "switched off", so
			// this states the requirement and does not name a cause.
			line, hint = "no kernel isolation (memfd_secret)", "; before Linux 6.5 memfd_secret needs the boot option secretmem.enable=y"
		}
		w = append(w, line+" — a sufficiently privileged process or debugger can read the memory, and hibernation writes it to disk"+hint)
	}
	if alloc && !c.NoDump {
		w = append(w, "not excluded from core dumps")
	}
	if alloc && !c.NoFork && c.GOOS != "windows" {
		// Windows has no fork: there is nothing to inherit and nothing to warn about.
		w = append(w, "mapping is inherited by forked children (no MADV_DONTFORK)")
	}
	if !c.FlushedWipe {
		w = append(w, "wipe is a constant-time store only — no cache-line flush on this architecture")
	}
	if !c.RuntimeSecret {
		w = append(w, "runtime/secret erasure inactive — Scrub is a best-effort stack-frame wipe; this is a build choice (GOEXPERIMENT=runtimesecret, linux/amd64 and linux/arm64 only), not a fault of this machine")
	}
	if !c.FrameScrub && !c.RuntimeSecret {
		w = append(w, "no stack scrub on this architecture — Scrub does not erase stack residue at all")
	}
	if !c.AsyncPreemptSuppressed {
		w = append(w, "async preemption not suppressed — the runtime may save the registers to ordinary memory inside a Scrub window")
	}
	if !c.VectorRegisterClear && !c.RuntimeSecret {
		w = append(w, "vector registers not cleared after a Scrub window — residue from vectorised crypto survives on this architecture")
	}
	if !c.GPRegisterClear && !c.RuntimeSecret {
		w = append(w, "general-purpose registers not cleared after a Scrub window — residue from scalar code and short copies survives on this architecture")
	}
	if alloc && !c.GuardPages {
		w = append(w, "no guard pages — buffer overflows are not trapped")
	}
	if c.UnauthenticatedSeal {
		w = append(w, "seal is not authenticated, nor encrypted off Windows (WithUnauthenticatedSeal) — a bit flipped while sealed is handed back as part of the secret")
	}
	if alloc && !c.DestroyQuarantine {
		w = append(w, "no destroy quarantine — a slice retained past Destroy can alias the next allocation")
	}
	return w
}

// String returns a compact one-line summary: the build identity, the
// protections in force, and the protections missing. runtime-secret, when off,
// is listed as not-built and not as missing: it is chosen when the program is
// built. It never prints secret material — Capabilities holds none.
func (c Capabilities) String() string {
	var have, miss []string
	flag := func(name string, on bool) {
		if on {
			have = append(have, name)
		} else {
			miss = append(miss, name)
		}
	}
	// A refused probe allocated nothing: its per-allocation fields are
	// neither in force nor missing, and are left out of both lists.
	perAlloc := func(name string, on bool) {
		if c.ProbeErr == nil {
			flag(name, on)
		}
	}
	perAlloc("off-heap", c.OffHeap)
	perAlloc("mlock", c.Mlocked)
	perAlloc("memfd_secret", c.MemfdSecret)
	perAlloc("no-dump", c.NoDump)
	perAlloc("no-fork", c.NoFork)
	flag("wipe+flush", c.FlushedWipe)
	if c.RuntimeSecret { // a build choice, see below
		have = append(have, "runtime-secret")
	}
	flag("frame-scrub", c.FrameScrub)
	flag("preempt-suppress", c.AsyncPreemptSuppressed)
	flag("vector-clear", c.VectorRegisterClear)
	flag("gp-clear", c.GPRegisterClear)
	perAlloc("guard-pages", c.GuardPages)
	perAlloc("destroy-quarantine", c.DestroyQuarantine)
	if c.ClosedAtRest { // an opt-in: listed when on, not counted missing when off
		have = append(have, "closed-at-rest")
	}

	var b strings.Builder
	b.WriteString(c.GOOS)
	b.WriteByte('/')
	b.WriteString(c.GOARCH)
	if c.Insecure {
		b.WriteString(" INSECURE(heap)")
	}
	if c.ProbeErr != nil {
		b.WriteString(" REFUSED(")
		b.WriteString(c.ProbeErr.Error())
		b.WriteByte(')')
	}
	if c.UnauthenticatedSeal {
		b.WriteString(" unauthenticated-seal")
	}
	if len(have) > 0 {
		b.WriteString(" [")
		b.WriteString(strings.Join(have, " "))
		b.WriteByte(']')
	}
	if len(miss) > 0 {
		b.WriteString(" missing:[")
		b.WriteString(strings.Join(miss, " "))
		b.WriteByte(']')
	}
	// The other flags stay under missing. Some of them follow from GOARCH, but
	// there no build of the same target would have them.
	if !c.RuntimeSecret {
		b.WriteString(" not-built:[runtime-secret]")
	}
	return b.String()
}

// Capabilities reports how THIS buffer's allocation is actually backed —
// the honest per-allocation counterpart to [Probe] (memfd_secret can fail
// per-call and fall through to mmap+mlock; this reflects what happened).
//
// The allocation facts are fixed at construction and remain valid after
// Destroy. DestroyQuarantine and AsyncPreemptSuppressed reflect the moment of
// the call: the first follows [SetQuarantineLimits], the second is process-wide
// and turns false if suppression has failed.
//
// A nil receiver reports every per-allocation field false; the process-wide
// fields are reported as for any other buffer.
func (s *SecureBuffer) Capabilities() Capabilities {
	if s == nil || s.bufferState == nil {
		return capsFromAlloc(allocInfo{})
	}
	return capsFromAlloc(s.backing)
}

// Capabilities reports how this arena's slab is actually backed. Every slot
// shares the slab's single allocation, so one report covers them all.
//
// The allocation facts are fixed at construction and remain valid after
// Destroy. DestroyQuarantine and AsyncPreemptSuppressed reflect the moment of
// the call, as for [SecureBuffer.Capabilities].
//
// A nil receiver reports every per-allocation field false; the process-wide
// fields are reported as for any other arena.
func (a *SecureArena) Capabilities() Capabilities {
	if a == nil || a.arenaState == nil {
		return capsFromAlloc(allocInfo{})
	}
	return capsFromAlloc(a.backing)
}

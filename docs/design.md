# secmem design

This document explains why secmem is built the way it is: which mechanisms it
uses, what each one buys, and what it costs. [threat-model.md](threat-model.md)
says what is and is not defended, and [testing.md](testing.md) how each claim is
tested.

There is no single defence. A secret in memory is exposed to swap, to crash
dumps, to other processes, to overflows in unrelated code, and to its own
persistence after you are done with it. Each needs a different mechanism, so
secmem combines several. They are described here from the allocation outward.

## Words used in these documents

- **Heap**: memory the Go runtime manages and its garbage collector frees.
  *Off the heap* is memory secmem asks the operating system for directly.
- **Locked**: the operating system may not write the page to swap or to the
  pagefile.
- **Borrow**: to read or write a secret inside a callback, as with `WithBytes`.
- **Guard page**: a page nobody may touch, on each side of a secret. An access
  that runs past the end crashes the program instead of reaching the secret.
- **Canary**: known bytes after a secret, checked later to see whether something
  wrote past its end.
- **Seal**: to encrypt a buffer in place and make its pages no-access until it is
  needed again.
- **`Scrub` window**: a function run by `Scrub`, which wipes the stack and the
  processor registers it used.
- **Residue**: copies of a key left in memory after it was used.
- **`runtimesecret` build**: a Go program built with
  `GOEXPERIMENT=runtimesecret` for 64-bit Linux, an experimental Go feature that
  erases more than `Scrub` can. Every other build is called a **legacy build**
  here, and that is what `go build` makes.
- **THP and KSM**: Linux features that move or merge memory pages, and so could
  make copies of a secret.
- **WER**: Windows Error Reporting, which writes crash dumps. **ACG**: Arbitrary
  Code Guard, a Windows setting that stops a process from creating new code.

## Why the memory lives off the Go heap

Every other decision depends on this one. A `[]byte` from `make` lives on
the Go heap, and the runtime owns it in ways that defeat every protection
below. Go's collector is *non-moving* for heap objects — a heap slice keeps
one address for its whole life, so there is no hidden second copy to hunt
down — but it does not *zero* what it frees: when the slice becomes garbage
its bytes stay in the span, unwiped, until the allocator hands that memory
to the next object, and the collector scans it in the meantime. You cannot
lock, guard, or change the protection of the page it sits on, because the
page is shared with whatever else the allocator placed there and the runtime,
not you, decides what happens to it. Copies on a goroutine's stack do move: the
runtime copies a stack when it grows or shrinks, and does not wipe the old one
(see [threat-model.md](threat-model.md#why-the-stack-specifically)).

secmem therefore allocates secret memory with `mmap` (Unix) or
`VirtualAlloc` (Windows), entirely outside the Go heap. The GC never scans
it and never recycles it; its pages hold nothing else; its address never
changes; and it is wiped before it is released. (One exception: if the operating
system refuses to make the pages writable again, they cannot be wiped. They are
released anyway, and `Destroy` returns the error.) There is one mapping and
secmem controls its lifetime, which is what makes wiping it meaningful. (Outside
`memfd_secret`, Linux may still move a locked page to another physical frame, and
the old frame keeps its contents until it is reused: see
[threat-model.md](threat-model.md#what-secmem-does-not-protect-against--on-any-platform).)

It is also why the API has no method that returns the backing slice. The
borrowing methods (`WithBytes`, `WithBytesErr`) lend it inside a closure. Nothing
in Go stops a closure from keeping or copying it. [`secmem-lint`](https://github.com/deadpoets/secmem/tree/main/secmem-lint)
finds the common ways that happens, not all of them.

The cost is that constructing secure memory is a syscall, not a bump
allocation, and that on platforms with no lockable off-heap memory secmem
*refuses to run* rather than silently placing secrets on the heap — a caller
who accepts that exposure has to say so explicitly with
`WithInsecureFallback`.

## Why the pages are locked (mlock / VirtualLock / memfd_secret)

Off-heap memory can still be swapped to disk by the kernel, and a swapped page
is a plaintext secret written to persistent storage, outliving the process and
often surviving a reboot. `mlock` (Unix) and `VirtualLock` (Windows) keep the
pages in RAM so they are not written there. Windows drops the lock when a page
is made no-access, which matters for a sealed or closed buffer (see
[windows.md](windows.md)). Neither lock covers hibernation, which writes RAM to
disk: see
[threat-model.md](threat-model.md#what-secmem-does-not-protect-against--on-any-platform).

On Linux, where it is available, secmem prefers `memfd_secret` (Linux 5.14 or
later; before 6.5 it [has to be switched
on](linux-environments.md#is-memfd_secret-live-and-how-to-turn-it-on)). This is
stronger than mlock in kind, not degree: the pages are removed from the kernel's
direct map, which means they are excluded from swap *and* are unreadable through
`/proc/<pid>/mem`, ptrace, and process core dumps, even by root. Code running in
the kernel can still reach them. The kernel also refuses to hibernate while any
such memory exists. `memfd_secret` can fail for one allocation and work for
another, so `Capabilities` reports what each allocation got.

## Why guard pages, and why they are PROT_NONE

Each secret allocation is bracketed by two guard pages —
`[ guard | secret pages | guard ]` — that are `PROT_NONE`: address space
with no backing frames, that faults on any access. They exist for the buffer
overflow in adjacent code that reads or writes past its bounds and wanders into
the secret. A `PROT_NONE` guard turns "silently read the neighbouring secret"
into "immediate, attributable SIGSEGV." The guards
are never wiped and never re-protected — touching them at all is a
bug — so the region code keeps a strict distinction between "the memory you
protect" (the inner secret pages) and "the memory you unmap" (the whole
reservation including guards). On the `memfd_secret` tier the guards are part
of the one secretmem mapping, so a kernel that charges the mapping at mmap
counts them against `RLIMIT_MEMLOCK`: two extra pages per buffer. A kernel
that charges secretmem per fault does not, because the guards are never
faulted. On the mmap+mlock tier they are not locked and cost nothing.

Every page of the secret area is faulted in before a `memfd_secret`
allocation is returned. On the per-fault kernels a first touch over the
budget is a `SIGBUS`, not an error, so the charge has to be taken where a
refusal can still be returned. The touch is a one-byte `getrandom(2)` into
each page: a fault inside a syscall's copy comes back as `EFAULT`, never as a
signal. It has to be the raw syscall, because the vDSO `getrandom` writes the
buffer from user mode, and the populate interfaces (`MADV_POPULATE_WRITE`,
`mlock`) are refused on a secretmem mapping. A refused page releases the
mapping and the allocation falls through to mmap+mlock.

## Why a canary as well as guard pages

Guard pages only catch an overflow that reaches a page boundary. An overflow
that stays *within* the mapping — writing a few bytes past the secret but
still inside the secret's own pages — would not hit a guard. So the slack
between the secret and the trailing guard holds a random canary, verified at
`Destroy`/`Release`. A modified canary means some code in this process wrote
past the end of a buffer: `ErrCanaryViolation`, reported but never fatal —
the wipe goes ahead, and the region is then released or quarantined. It is a bug
report about your process, covering the overflows too small to reach a guard
page.

## Why Seal / Unseal exists on top of locking

mlock and `memfd_secret` protect the secret while the process is behaving.
They do nothing about a read primitive *inside* the process — a
use-after-free, an out-of-bounds read gadget, a logging bug — that discloses
whatever memory it can reach. `Seal` addresses the long tail of idle time:
it sets the secret region to `PROT_NONE`, so while sealed a stray read
anywhere in the process *faults* on the secret instead of disclosing it, and
it encrypts the contents, so what reads the memory without going through the
mapping gets ciphertext.

The design intent is the "dormant-key pattern": a long-lived secret (an SSH
agent's key, a service's signing key) spends almost all of its life sealed, and
is unsealed only for the microseconds of an actual use, under a lock, then
resealed — including on error paths. The
[`hardened-ssh-agent`](https://github.com/deadpoets/secmem/tree/main/examples/hardened-ssh-agent) example is this pattern
carrying a real workload. Seal is explicitly *not* a defense against code
executing in the process (it can call `Unseal` itself) or cold-boot capture (the
prekey is in RAM too, and on Windows so is the kernel's key); it shrinks the
window in which a disclosure bug can reach a plaintext secret from "always" to
"the moment of use."

### Why Seal encrypts, and with what

`PROT_NONE` is a rule about one mapping. `/proc/<pid>/mem` ignores it, a dump
ignores it, and RAMBleed never sees a mapping at all. So `Seal` also XORs the
region with a keystream, on every platform. Three choices need a reason:

- **The key is a hash of 16 KiB, derived for each use.** Encrypting a 32-byte
  key under another 32-byte key in the same process moves the target and does
  not make it harder to hit. A reader who gets bits slowly and with errors has
  to get all 131072 of the prekey's right. This is OpenSSH's answer to
  RAMBleed. It is no answer to a complete, exact image of the process, which
  holds the prekey too; on Windows `CryptProtectMemory` is applied on top for
  that case, because its key is the kernel's.
- **HMAC-SHA-512 in counter mode, not AES or ChaCha20.** The standard
  library's AES keeps its key schedule on the heap, where nothing can wipe it,
  and it exports no ChaCha20. HMAC-SHA-512 was already here for the tag, runs
  entirely on the stack, and is slower: about 0.12 ms more per seal cycle for a
  one-page buffer.
- **Never without the tag.** A flipped ciphertext bit becomes the same flipped
  plaintext bit, so `WithUnauthenticatedSeal` turns off both.

The canary slack is ciphertext as well, so a sealed buffer that is wiped by
`WipeAllSecrets` or freed by the garbage collector has no canary to check.
`Destroy` decrypts first and does check it.

### Why Seal authenticates its bytes

`PROT_NONE` stops the process reading or writing a sealed page. It does not
stop DRAM from changing underneath it: a Rowhammer flip or a soft error lands
in the physical row regardless of the mapping, and a write that races the
reseal lands before the protection does. For a signing key that is the worst
kind of fault: a signature under a key that differs from the real one in a known
bit leaks that bit. So `Seal` takes a keyed tag over the whole inner region as it
sits at rest and `Unseal` verifies it, in constant time, before it reads or
decrypts anything. A mismatch is `ErrIntegrity`; the buffer stays sealed, and
a later `Unseal` verifies again, so the failure is closed rather than
destructive. `Destroy` verifies too and reports, the way it reports a canary
violation, and wipes either way.

The tag is keyed because an unkeyed digest of a password-sized secret on the Go
heap would confirm guesses offline. The key is SHA-512 of a 16 KiB prekey,
locked once per process on the first `Seal`, recomputed on the stack inside a
`Scrub` window for every tag and never cached — the OpenSSH key-shielding shape,
shared with the cipher above. The prekey is read-only for its life and is wiped
by `WipeAllSecrets` like any other secret; a zeroed prekey must never derive a
key, so the next `Seal` allocates a fresh one and the generation number sealed
buffers carry tells one sealed under the old prekey apart from a corrupted one.
If the prekey cannot be locked, `Seal` fails; a buffer constructed with
`WithUnauthenticatedSeal` is the visible, per-buffer way to accept page
protection alone, and `Capabilities` reports it. The construction and its costs
are set out in `sealauth.go`; the fault it catches is injected deterministically
in `sealauth_test.go`, with the opt-out as the control that shows the altered
bytes being handed back.

### Why ReadOnly is a flag *and* a page protection

`ReadOnly` sets the region to `PROT_READ`, so a stray *write* through a
retained pointer faults rather than corrupting the secret. But a write
through the library's own mutating methods (`CopyIn`, `SetByteAt`,
`Truncate`, `ReadFrom`) would also hit that `PROT_READ` page and fault the
process — which contradicts the library's rule that *misuse of its methods
returns an error, never crashes*. So read-only is tracked as a struct flag as
well: the mutating methods check it and return `ErrReadOnly` at the API
boundary, and the page protection is the backstop for raw-pointer writes that
bypass the methods. Two layers for one property, because they cover different
bypasses. The one write the flag cannot intercept is a write through the
slice a borrow hands out (`WithBytes`): the accessor cannot know what the
closure will do, so that write reaches the page and faults — the documented
exception, see pitfalls.md §5.

Because the flag is the source of truth, it is preserved across a seal cycle:
`Seal` lifts the `PROT_READ` protection for the moment it must write (it
encrypts in place), and `Unseal` re-applies it — so a
read-only buffer that spends hours sealed is still read-only when it wakes,
and the physical page protection always matches the flag.

`FuzzBufferLifecycle` and [`securebuf_readonly_test.go`](../securebuf_readonly_test.go)
test this.

## Why the wipe is architecture assembly with a cache flush

Zeroing a secret in Go is deceptively hard: a plain loop that writes zeros
and never reads them back is "dead" by the compiler's analysis and can be
optimized away entirely, leaving the secret intact. secmem's wipe is
hand-written assembly on amd64 and arm64 — `REP STOSB` bracketed by fences
on amd64, a fenced store loop on arm64 — which the compiler cannot see into
and so cannot elide, followed by a cache-line flush (`CLFLUSH`/`CLFLUSHOPT`
on amd64, `DC CIVAC` on arm64).

The flush buys less than it may seem to. CPU caches are coherent: from the
moment the stores retire, every load on every core — an attacker's included —
sees zeros, flushed or not. A dirty line is not a window in which software can
still read the old bytes. What the flush changes is *when the zeros reach DRAM*:
until they do, the physical cells still hold the secret, and that is visible
only to something that reads memory without going through the cache hierarchy —
a DMA-capable device, or a cold-boot capture of the modules.
[threat-model.md](threat-model.md) puts full-RAM capture out of scope (no
userspace scheme survives it), so the flush is defence in depth against a threat
the model does not otherwise cover, bought for a few hundred cycles per page. On
platforms without the assembly path, the wipe falls back to a barriered store
loop — still correct against elision, just without the flush — and
`Capabilities` reports `FlushedWipe: false` so the caller knows which they got.
The wipe runs on `Destroy`, and again from the janitor's paths as a backstop.

## Why there is a janitor, and a termination-wipe

Memory a process has freed or exited with keeps its contents until the kernel
clears the page to give it to someone else, which may be long afterwards. secmem
registers every secure allocation with an internal "janitor", which covers two
cases where `Destroy` was not called:

- a buffer that became unreachable is wiped by a `runtime.AddCleanup` cleanup,
  some time after the garbage collector notices;
- `InstallTerminationWipe`, if the program calls it, wipes every registered
  buffer when the process gets SIGINT or SIGTERM, or the signals it is given.

Nothing covers a process that ends any other way: SIGKILL, SIGHUP by default,
the OOM killer, `os.Exit`, `log.Fatal`, a fatal runtime error, a `main` that
returns without destroying its buffers, or an unrecovered panic (which runs only
the deferred calls of its own goroutine). Those skip the wipe. Call `Destroy`;
the janitor is a backstop.

The wipe makes the region writable first, which is why `Destroy` works on sealed
and read-only buffers without the caller restoring them.

## Why redaction is built into the types

A secret also escapes when the program logs the wrong variable, and no memory
protection helps with that. So the types answer the interfaces that `fmt`,
`encoding/json`, and `log/slog` dispatch on with a fixed `[REDACTED]` sentinel.
`Secret` implements `String`, `GoString`, `MarshalText`, `MarshalJSON` and
`LogValue`; `SecureBuffer` (and `SecureArena`, `ArenaSlot`) implement `String`,
`GoString`, `Format` and `LogValue`, and having no exported fields encode as
`{}` under `encoding/json`. So the default, laziest thing a developer can do
(`log.Printf("%v", secret)`) is already safe. `Secret`'s `MarshalJSON`
deliberately *redacts* rather than *erroring*: a caller who ignores the error
still cannot leak. The separate [`redact`](../redact/) package extends this to
arbitrary log output with a `slog.Handler` that sanitizes strings that look like
a credential or have high entropy. It works on patterns, so it misses a secret
that looks like ordinary text. Encoders the types do not implement, such as
`gob`, see no exported field holding the plaintext.

## Why the platform story is explicit rather than uniform

secmem could present a single uniform API that silently does less on weaker
platforms. It does not, because the guarantees differ: `memfd_secret` is
Linux-only, the cache-flushing wipe is amd64/arm64 only, and Windows excludes
memory from WER dumps where Linux uses `MADV_DONTDUMP`. `Capabilities` reports
which protections one allocation got, `Probe()` what the machine provides,
`Warnings()` what is missing, and the [platform
matrix](../README.md#the-platform-guarantee-matrix) what to expect.

## The stack, in one view

```
                         defends against            mechanism
  ────────────────────── ────────────────────────── ──────────────────────────
  off the Go heap        GC scan, unzeroed free,     mmap / VirtualAlloc
                         no lock/guard/protect
  page locking           swap-to-disk                mlock / VirtualLock
  kernel isolation       /proc/pid/mem, ptrace,      memfd_secret (Linux 5.14+)
                         core dumps
  dump exclusion         crash/WER dumps             MADV_DONTDUMP / WER exclude
  guard pages            overflow into the secret    PROT_NONE brackets
  canary                 intra-mapping overflow      random slack + verify
  Seal (idle)            stray reads in the process, PROT_NONE + keystream cipher
                         partial reads of RAM        (+ CryptProtectMemory, Windows)
  Seal tag               bit flips while dormant     HMAC-SHA-512, 16 KiB prekey
                         (Rowhammer, soft error)     verified before Unseal
  ReadOnly               stray writes                PROT_READ + API flag
  wipe                   remanence in RAM            asm zero + cache flush
                         (flush: DRAM, vs DMA/cold
                         boot — out of scope, depth)
  Scrub vector clear     residue in XMM/YMM/ZMM, V   VZEROALL+VPXORQ / VEOR after fn
  Scrub GP clear         residue in scalar registers zero caller-clobbered GPRs
                         (saved by async preemption) after fn (amd64/arm64/386)
  closed at rest         stray reads/writes between  no-access except while in
                         uses (opt-in)               use; WithClosedAtRest
  destroy quarantine     slice kept past Destroy     range held no-access, FIFO
                         aliasing the next buffer    (Linux, Windows; bounded by
                                                     SetQuarantineLimits)
  janitor + term-wipe    a forgotten Destroy,        GC cleanup + signal handler
                         SIGINT/SIGTERM
  redaction              logging the secret          Stringer/Marshaler sentinels
  refuse-by-default      silent heap fallback        ErrNoSecureMemory
  static borrow check    common heap-copy mistakes   secmem-lint (go vet)
```

The rows are not independent of each other. A complete copy of RAM defeats most
of them at once, and code running in the process defeats all of them. What they
have in common is that a platform that cannot provide one says so, except where
[threat-model.md](threat-model.md) states a limit that cannot be detected.

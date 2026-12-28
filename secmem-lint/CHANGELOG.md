# Changelog: secmem-lint

What changed in each release of `github.com/deadpoets/secmem/secmem-lint`. The core
module has [its own changelog](https://github.com/deadpoets/secmem/blob/main/CHANGELOG.md). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the version is `0.x`, minor versions can change what is reported; such changes
are called out.

Dates are the day the release was tagged, in US Eastern time. Released entries are
not rewritten: a statement later found wrong has a line marked *Correction* below
it, with the date of the correction.

## [Unreleased]

A lint run that passed may now fail: E5 and E4 report more, and a bare `//nolint` no
longer counts.

### Changed

- **A bare `//nolint` no longer suppresses a finding**, with or without an
  explanation. It was usually written for another tool, and could hide a leaking
  secret. The finding says that the `//nolint` on its line does not count.
  `//nolint:secmem-lint`, and a list that names `secmem-lint` or `all`, still work.

- **E5's message names the way out for a public value.** A value such as a MAC that you
  publish is no secret, and the analyzer cannot know that. The message now says to
  suppress the finding with `//secmem:allow` and the reason. What is reported is the
  same.

- **E5 accepts more ways to wipe.** `wipe32(&k)` and `kp := &k` for an array, a method
  on the variable such as `k.Wipe()`, and helpers named `bzero`, `explicitBzero` or
  `cleanse` now count as a wipe, for `CopyOut` too. A `CopyOut` through a pointer to a
  local array (`kp := &k`) is now reported when nothing wipes the array.

- **E2 reports an append of borrowed bytes to a whole borrowed slice**, `append(q, b...)`. A borrowed slice
  has no spare capacity, so this always copies the secret to the heap. Append to a window
  that leaves room, such as `q[:0]`, or use `copy`.

### Added

- **`//secmem:allow reason` suppresses a finding**, at the end of the reported line or
  alone on the line directly above. The reason is required: without one the finding
  stays and says why. golangci-lint does not read this form, so its warning about the
  unknown linter `secmem-lint` ends once your directives use it.
- **`-cnsa20` reports calls to `secmem-crypto` whose algorithm is not in CNSA 2.0**,
  the NSA's list for US national security systems, and names the replacement if there
  is one. Off by default. Outside those systems the reported algorithms are sound.
- **E5 reports `copy` and `append` too.** Inside a borrow, `x := append([]byte(nil),
  b...)`, or `copy` into a slice or array made there, is an ordinary Go copy of the
  secret. It is now reported when the closure never wipes it, outside `_test.go` files
  by default. Use the borrowed slice itself, or wipe the copy: `defer
  secmem.SecureWipe(x)` after a `copy`, `defer func() { secmem.SecureWipe(x) }()` with
  an `append`. A plain `defer secmem.SecureWipe(x)` before the `append` wipes only the
  length `x` has at that point, so it does not count, unless the append writes inside
  that length (`append(x[:0], b...)`). Earlier versions called the unwiped copy the
  recommended idiom. It is not.
- **E4 knows more key parsers and decoders**: `tls.X509KeyPair`,
  `encoding/pem.Decode`, `ecdsa.ParseRawPrivateKey`, `mlkem.NewDecapsulationKey768`
  and `NewDecapsulationKey1024`, and `encoding/json/v2.Unmarshal`.
- **E4 finds a sink reached through an embedded type.** `s.Printf("%x", b)` on a
  struct that embeds `*log.Logger` was silent; the same holds for an embedded
  `*slog.Logger`, `*bytes.Buffer` or `*testing.T`.
- **R1 reports `secmem.WipeAllSecrets` inside a borrow.** It waits for that borrow to
  end, so it always deadlocks.

### Fixed

- **A closure that returns only an error is no longer reported.**
  `_, err := bytes.NewReader(b).WriteTo(conn); return err` was called a leak, and so
  was the `bool` of `bytes.Cut`. An error that a method builds from the secret is now
  missed; `return &myErr{b}` is still reported.
- **A function given to `time.AfterFunc` or `context.AfterFunc` runs later**, so R1 no
  longer calls it a deadlock.
- **A window onto another borrowed slice, declared in the closure that copies, is no
  longer reported as leaving it**: `out := q[:0]; out = append(out, b...)`, which is right as long as `b`
  fits, and `rest := q; rest = rest[n:]`.
  Neither is a nested append onto a slice made in the closure, `x = append(append(x,
  'k'), b...)`, if it is wiped.
- **`-strict` no longer reports `buf.WithBytes(secmem.SecureWipe)`** as a closure that
  cannot be checked.

### Documentation

- The README gives `go get -tool` as the way to pin the linter in `go.mod`.
- The limits name more shapes: the copy made by a conversion to an array (`k :=
  [32]byte(b)`), a wipe in a loop over a list of slices, two framing shapes that are
  reported although nothing leaves, and keys read from a file straight to the heap,
  such as `tls.LoadX509KeyPair`.
- The README no longer says that the analyzer can be used as a golangci-lint plugin.
  No such setup is tested.
- The README says that this module stays at `0.x`, and that a minor version can add a
  rule that is on by default.

## [secmem-lint/v0.8.0] - 2026-12-27

### Changed

- **`golang.org/x/tools` moves to v0.54.0.**

- **The `json.Unmarshal` finding says what to do.** Plain `string` and
  `[]byte` fields are heap copies. Give each secret field an `UnmarshalJSON` that
  calls `secmem.NewSecret`, then suppress the line. What is reported is the same.

### Added

- **R1 covers the new `Marshal` methods**: calling one inside the
  same key's `WithSeed` is reported.
- **L2 reports an exit that skips a deferred `Destroy`.** `os.Exit`,
  `log.Fatal` and the fatal calls of logrus, zap and klog end the process without
  running deferred calls, so the secret is not wiped. On by default, so a lint run
  that passed may now fail. Return an error and exit afterwards, or call
  `secmem.WipeAllSecrets()` first. `t.Fatal` is not reported.
- **E5 reports `CopyOut` into a slice or array that the same
  function made and never wipes.** On by default outside `_test.go` files; `-strict`
  covers those too. Borrow the secret with `WithBytes`, or add
  `defer secmem.SecureWipe(dst)`.
- **The rules know `Secret.Buffer`, `Secret.WithBytesErr`, and
  `Seal` and `Unseal` on every key type.** Calling one that takes the lock inside
  the same key's borrow is reported. `X25519Key.PublicKey` no longer is, because
  it no longer takes the lock.

## [secmem-lint/v0.7.1] - 2026-12-26

The analyzer knows the key types `secmem-crypto` v0.12.0 adds.

### Added

- **Knows `MLKEM1024Key`.** Calling `Decapsulate` or `Destroy` on a key from
  inside its own `WithSeed` closure is reported.
- **Knows `MLDSASigner`.** Calling `Sign` or `SignMessage` on a signer from
  inside its own `WithSeed` closure is reported, like the other keys: `Sign`
  asks the seed's buffer whether it is sealed, a read acquire on the lock the
  borrow holds.

## [secmem-lint/v0.7.0] - 2026-11-22

No change to the analyzer. Minor because the module's dependency floor
rises, which is how `gorelease` classifies it.

### Changed

- **`golang.org/x/tools` moves to v0.53.0** (was v0.52.0).

## [secmem-lint/v0.6.2] - 2026-11-14

No change to the analyzer.

### Changed

- **The module ships its own `LICENSE` and `NOTICE`**, for the reason given
  under secmem-crypto v0.10.2.
- **`go.mod` carries `toolchain go1.27.4`**, the release CI pins.

## [secmem-lint/v0.6.1] - 2026-10-22

Two bugs in v0.6.0's suppression and wrapper handling. No API change; a
project that relied on a bare `//nolint // reason` not suppressing anything
sees fewer findings, and one with multi-closure wrappers may see more.

### Fixed

- **`secmem-lint`: `//nolint // reason` suppresses a finding**, as the
  documentation said. Only an exact `//nolint` did; the common form with an
  explanation after it was ignored. Directives now follow golangci-lint's
  grammar: a bare `nolint` covers every linter, and `nolint:<list>` covers
  secmem-lint only when the list names `secmem-lint` or `all`.
- **`secmem-lint`: every closure a borrowing wrapper forwards is checked.** A
  wrapper that forwards two or more closure parameters had only the first
  one's argument checked at its call sites, so a leak in another went
  unreported, including the `-strict` report of an unresolvable closure.

## [secmem-lint/v0.6.0] - 2026-10-22

*Correction, 2026-12-27:* this release was tagged on 2026-10-21 (the 22nd in
UTC).

The analyzer reports `ExposeString` as it reports `string(b)`, and checks
the closures passed to a function that forwards one to a borrowing accessor.
No exported API changed; this is a minor rather than a patch because the new
findings can fail a downstream CI run that passed before.
`golang.org/x/tools` moves to v0.52.0.

### Added

- **`secmem-lint`: `ExposeString` is an E4 finding wherever it is written**
  ([#159](https://github.com/deadpoets/secmem/issues/159)), as a call, method
  value or method expression. It makes the heap string `E1` reports for
  `string(b)`, without a closure for `E1` to see. A deliberate egress is one
  `//nolint:secmem-lint` line; code that calls it today gains a finding.
- **`secmem-lint`: borrowing wrappers are checked at their call sites**
  ([#158](https://github.com/deadpoets/secmem/issues/158)). A function or
  method that forwards a func parameter unchanged to a borrowing accessor
  counts as one, so the literals its callers pass are checked, and `-strict`
  no longer reports its forwarding line. The result is a `go/analysis` fact,
  so it holds across packages; `go vet` now runs the tool over dependencies
  to collect it.

## [secmem-lint/v0.5.0] - 2026-10-11

The analyzer reports three escape shapes it missed — a borrowed value
stored in a named result, followed through a type-switch binding, or
assigned outward by a `range` clause — and its reentrancy rule covers the
secmem-crypto key types. No exported API changed; this is a minor rather
than a patch because the new findings can fail a downstream CI run that
passed before. `golang.org/x/tools` moves to v0.51.0.

### Fixed

- **`secmem-lint`: E3 reports borrowed bytes stored in a named result of the
  borrowing closure** (`err = &keyErr{raw: b}; return`), including a store
  made by a deferred literal. Only explicit return operands were checked.

- **`secmem-lint`: a borrowed value is followed through a type-switch
  binding** (`switch t := v.(type)`), so an escape of `t` is reported like
  one of `v`.

- **`secmem-lint`: E3 reports a `range` clause written with `=`** that
  assigns borrowed bytes to an outer variable, field or element
  (`for _, outer = range [][]byte{b} {}`).

- **`secmem-lint`: R1 covers secmem-crypto keys.** `Sign`, `SignMessage`,
  `SharedSecret`, `PublicKey`, `ConstantTimeEqual`, `Decapsulate` and
  `MarshalOpenSSHPrivateKey*` called on the same key inside its own
  `WithSeed` / `WithScalar` / `WithDER` are reported, as are
  `Secret.ConstantTimeEqual` / `WriteTo` / `Destroy` inside
  `Secret.WithBytes`. The method table is keyed by type, and a test fails for
  any exported method of a borrowing type that is not classified.

- **`secmem-lint -strict`: L1 treats every secmem / secmem-crypto type with
  a `Destroy` as owned**, so a parsed `Signer`, an `Argon2Workspace` /
  `Argon2Pool` and a `Secret` that are never destroyed or handed off are
  reported.

## [secmem-lint/v0.4.0] - 2026-10-02

*Correction, 2026-12-27:* this release was tagged on 2026-10-03.

The analyzer closes the holes the review found: a local struct or array is no
longer a blanket "inside", the `bytes` and `slices` helpers carry taint and
are sinks, `log/slog.With` and `math/big` setters are sinks, and generic and
method-expression shapes that were silent even under `-strict` are checked.
No exported API changed, but code that vetted clean against v0.3.0 can now
report findings. Minor: analyzer behaviour changed, as for v0.3.0; `x/tools`
moves to v0.50.0.

### Fixed

- **`secmem-lint`: a local struct or array value is no longer a blanket
  "inside".** `inner()` returned true for any local whose type was a struct or
  array before looking at what its fields held, so a write through a slice or
  pointer field or element that aliased outer memory was silent:
  `l := holder{b: sink}; copy(l.b, b)`, `arr[0] = out; copy(arr[0], b)`,
  `q := pholder{p: outp}; *q.p = b`, `m.dst = out; copy(m.dst, b)` — while the
  README promised that an unproven local is reported as outside. A reference
  held in a field or element of a local aggregate is now followed to what was
  stored at that path (an access-path index over assignments, composite
  literals and implicit address-taking — `&s`, a slice of an array `arr[:]`,
  a pointer-receiver method call or method value on `s`), and is inside only
  when every value ever stored there is fresh or a borrowed slice. Values
  written directly, and fields made fresh inside the closure
  (`s.b = make(...)`, `holder{b: make(...)}`), stay clean. A reference
  reached through a pointer, slice or map (`p.buf`, `hs[i].buf`, `*pp`) is
  not followed and is therefore outside, which also makes a fresh heap
  container (`p := &holder{b: make(...)}`) a reported shape where it used to
  be accepted along with `&holder{b: out}`; the README says so and names the
  remedy (hold the scratch in a local value, an array, or a fresh slice held
  directly in a local).

- **`secmem-lint`: the `bytes` and `slices` helpers are covered.** Only
  `bytes.Clone/Join/Repeat` and `slices.Clone/Concat/Repeat` were sinks and no
  `bytes` function carried taint, so `sink = bytes.TrimSpace(b)` — the
  strip-the-newline-off-a-password idiom — and `TrimSuffix`, `Cut`, `Split`,
  `Fields`, `Lines`, the `*Seq` iterators, `slices.Clip`, `Grow`, `Delete*`,
  `Compact*`, `Insert` and `Replace` were silent. Their results now carry
  taint (they return a window onto their argument), and the helpers that
  return a heap copy — `ToUpper`, `ToLower`, `ToTitle`, `Title`, `Map`,
  `Replace`, `ReplaceAll`, `ToValidUTF8`, `Runes` — are sinks.

- **`secmem-lint`: sink-table holes closed.** `log/slog.With` (every other
  slog package function was listed); `math/big.Int.SetBytes` and `SetString`
  (so `&ecdsa.PrivateKey{D: new(big.Int).SetBytes(b)}` is reported — the
  copy the ssh-agent example goes out of its way to avoid);
  `crypto/ed25519.PrivateKey.Sign` and `Seed` (the same FIPS-cache path as
  the `ed25519.Sign` sink); the `encoding/json`, `xml` and `gob`
  `Encoder.Encode` methods (`json.Marshal` was a sink, the encoders were
  not); `sync.Map` and `sync/atomic.Value`/`Pointer` `Store`, `LoadOrStore`,
  `Swap` and `CompareAndSwap` (the concurrency-safe forms of the map store
  already reported); and `context.WithValue` as a retaining constructor. A
  method sink also fires when its receiver is the borrowed slice. A sink's
  result is deliberately not re-tainted, so one leak yields one finding.

- **`secmem-lint`: shapes that were silent even under `-strict`.** A generic
  borrowing function passed by name (`func leak[T ~[]byte](b T)`) had no
  `[]byte` parameters resolved from its declared type parameter and its body
  was never checked; the method-expression spelling
  `(*secmem.SecureBuffer).WithBytes(buf, fn)` was not recognised as a borrow;
  a method value bound more than once left its inline literal unchecked;
  `for c := range seq` over a tainted iterator tainted nothing (the element
  arrives in the range's first variable); reentrancy through an embedded
  buffer matched `e.Len()` but not `e.SecureBuffer.Len()`; `//nolint:all`
  was not honoured; strict L1 never saw `var buf, _ = secmem.NewBuffer(...)`.
  Each is now resolved (a generic's parameters come from the instantiated
  signature at the call, including an explicit `leak[[]byte]`; a method value
  bound only to borrowing accessors has its closure checked with the
  receiver's identity left undecided, and one that is only sometimes a
  borrowing accessor gets a strict diagnostic), and each is pinned by a
  testdata case. The README and package documentation were rewritten so every
  sentence about what is and is not resolved is exactly true.

## [secmem-lint/v0.3.0] - 2026-09-13

The escape check follows the borrowed bytes through aliases, conversions,
composites and closures, resolves the accessor through more call shapes and
knows many more sinks, and the recommended idioms stop reporting. No exported
API changed, but code that vetted clean against v0.2.0 can now report
findings. Minor: analyzer behaviour changed, as for v0.2.0.

### Added

- **`secmem-lint`: the escape check follows the bytes, not just the
  identifier.** A borrowed slice now taints every local derived from it —
  aliases, elements, conversions (`any(b)`, `[]byte(b)`), composites
  (`holder{b}`, `msg{b}` on a channel, `&myErr{b}` returned), element-wise
  copy loops, closures that capture it, `unsafe.String` / `SliceData` /
  `Pointer`, `reflect.ValueOf`, `bytes.NewReader` — and a finding fires
  where a tainted value reaches memory outside the closure. The accessor call
  is resolved through more shapes too: a closure held in a local assigned
  once, a package-level function passed by name, a method value
  (`f := buf.WithBytes`), an interface receiver with a borrowing-shaped
  method, and a `type raw = []byte` parameter. `-strict` now also reports a
  closure it cannot resolve, so coverage gaps are visible instead of silent.
  The sink table gains `os.WriteFile`, the `Write` methods of `bytes.Buffer`
  / `strings.Builder` / `bufio.Writer` / `os.File`, the `json` / `xml` /
  `gob` decoders, `hex.Dump` / `AppendEncode`, `base64` / `base32`
  `AppendEncode`, `slices.Concat`, `bytes.Join` / `Repeat`, `slog.Any` /
  `String` / `Group` and `Logger.With`, the `testing` log methods, and the
  stdlib / `x/crypto` ciphers, key parsers and KDFs that copy a key into heap
  state. `io.Writer` / `net.Conn` interface values stay unflagged by design.
  Reentrancy resolves aliases (`b2 := buf`) and method values (`l := buf.Len`),
  and covers `ArenaSlot.Release` and the arena's exclusive-lock methods
  (`Destroy`, `ReadOnly`, `ReadWrite`) inside a slot borrow. No API changed,
  but code that vetted clean against v0.2.0 can now report findings, so a CI
  step running the analyzer may start failing on upgrade.

### Changed

- **`secmem-lint`: the recommended idioms no longer report.** `copy` / `append`
  into another borrowed slice (the decrypt-into pattern, nested either way),
  into an array or struct declared inside the closure, or into a local slice
  made with `make` / a literal is not an escape; a func literal that calls the
  buffer but is only assigned or returned runs after the lease and is not
  reentrant; the slice's address as a `uintptr` is not the secret. The README
  and package doc now say exactly what the analyzer resolves and what it does
  not, and the `-strict` flag is documented in the form `go vet` accepts.

## [secmem-lint/v0.2.0] - 2026-09-07

The analyzer stopped certifying code it never examined: eight false-negative
classes closed, and receivers and parameters matched by object rather than by
name. Minor: analyzer behaviour changed.

### Fixed

- **`secmem-lint` no longer certifies code it never examined.** Eight
  false-negative classes, every one of which reported clean rather than
  reporting a limitation:

  - Assignment escapes matched only a bare identifier, so `s.field = b`,
    `m[k] = b`, `out[i] = b` and `*p = b` were all silently clean — stashing a
    borrowed slice in a struct field being the most natural way to leak one.
    Targets are now classified by shape, with a local struct or array value
    still correctly treated as staying inside the lease.
  - Logging **methods** could never match. The sink table is keyed by
    `import/path.Func`, so `sl.Info(b)`, `l.Printf("%s", b)` and
    `slog.Default().Warn(…, b)` all resolved their receiver to a variable or a
    call result rather than to a package name. Now matched by receiver type, so
    an unrelated `Info` method is still not swept in.
  - `append(dst, b[:n]...)` escaped unflagged, because only a bare identifier
    was matched where the rest of the file already used `refersToParam`.
  - `panic(b)` was not flagged, though the value lands in the runtime traceback
    and in any `recover()`.
  - Sink table omissions: `log.Panicln` (both its siblings were present),
    `log/slog.Log`, `log/slog.LogAttrs`, `fmt.Append`, `fmt.Appendf`,
    `fmt.Appendln`.
  - The reentrancy set omitted `SetByteAt`, which takes the **exclusive** lock
    and is therefore an unconditional self-deadlock, and the `rLock`
    inspectors `Len`, `MappedLen`, `IsSealed`, `IsDestroyed` — a nested read
    acquire deadlocks as soon as a writer queues between the two, because the
    lock is writer-preferring.

  All fifteen new fixture cases were verified to fail against the previous
  analyzer, so none of them is a vacuous assertion.

  The improved analyzer immediately caught a real instance in this repo's own
  shipped example: `ExampleScope` called `buf.Len()` from inside
  `buf.WithBytesErr`, taking the read lock a second time from within the borrow.
  Fixed to use `len(b)`, which the borrowed slice already carries and which
  needs no lock — the pattern the example should have been demonstrating.

- **`secmem-lint` matches receivers and parameters by object, not by name.**
  The reentrancy check silently did nothing when the buffer lived in a struct
  field or any non-identifier receiver, and the goroutine-capture check flagged
  shadowed variables that merely shared a parameter's name. Both were one
  defect — matching AST shape instead of `types.Object` — and are fixed together.

## [secmem-lint/v0.1.0] - 2026-07-14

First tagged release of the `secmem-lint` module — a `go/analysis` analyzer
(and `cmd/secmem-lint` vet tool) enforcing secmem's borrowing-closure
discipline at compile time: the slice borrowed from `WithBytes`/`WithBytesErr`
(and `WithScalar`/`WithSeed`/`WithDER` in `secmem-crypto`) must not escape the
closure. Default checks cover `string()` conversion, append-spread, copy /
channel / goroutine / assign-to-outer escape, and dangerous stdlib sinks;
`-strict` adds the same-buffer-reentrancy (R1) and secret-in-plain-string (N1)
checks. Its own module (`golang.org/x/tools` only), so it adds nothing to
either library module's dependency graph.

*Correction, 2026-12-27:* it does not enforce the rule at compile time. It is a
`go vet` tool that detects a list of common mistakes; the compiler accepts all
of them.

[Unreleased]: https://github.com/deadpoets/secmem/compare/secmem-lint%2Fv0.8.0...HEAD
[secmem-lint/v0.8.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.8.0
[secmem-lint/v0.5.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.5.0
[secmem-lint/v0.7.1]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.7.1
[secmem-lint/v0.7.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.7.0
[secmem-lint/v0.6.2]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.6.2
[secmem-lint/v0.6.1]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.6.1
[secmem-lint/v0.6.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.6.0
[secmem-lint/v0.3.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.3.0
[secmem-lint/v0.2.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.2.0
[secmem-lint/v0.4.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.4.0
[secmem-lint/v0.1.0]: https://github.com/deadpoets/secmem/releases/tag/secmem-lint%2Fv0.1.0

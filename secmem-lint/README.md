# secmem-lint

A [`go/analysis`](https://pkg.go.dev/golang.org/x/tools/go/analysis) linter that
finds common ways a secret escapes from
[secmem](https://github.com/deadpoets/secmem), as a `go vet` tool.

secmem hands a secret's bytes to your code only inside a callback, called a
*borrowing closure* in this page — the argument to `SecureBuffer.WithBytes` /
`WithBytesErr`, `ArenaSlot.WithBytes` / `WithBytesErr`, `Secret.WithBytes` /
`WithBytesErr` (and `WithScalar` / `WithSeed` / `WithDER` in `secmem-crypto`). That slice is valid
**only** for the duration of the closure and must not be stored, copied into an
escaping value, sent to another goroutine, or otherwise allowed to outlive the
call. secmem documents that rule and tests it for its own code at run time; this
analyzer looks for the common ways **your code** breaks it. It detects a bounded
set of shapes, listed below. A clean run does not prove that nothing escapes,
and it does not fail `go build`: run it in CI.

It is a standalone module that depends only on `golang.org/x/tools` and imports
neither secmem module, so it never enters your library's dependency graph.

## Install

Pin it in your module, so that its version is in `go.mod`, moves in a reviewed
change, and is the same on every machine:

```sh
go get -tool github.com/deadpoets/secmem/secmem-lint/cmd/secmem-lint@latest
go vet -vettool="$(go tool -n secmem-lint)" ./...
```

`go tool -n` prints the path of the program, and builds it if needed. This adds
`golang.org/x/tools` and what it needs to your `go.mod` as indirect requirements, and
can raise their versions there.

To install it for yourself instead:

```sh
go install github.com/deadpoets/secmem/secmem-lint/cmd/secmem-lint@latest
```

Rules L2 and E5 are new in v0.8.0. `//secmem:allow` and `-cnsa20` are new in v0.9.0.

This module stays at `0.x`, also after the core reaches `v1`: a new minor version can add
a rule that is on by default, so a clean run may then report something. The core's README
says [what version 1
promises](https://github.com/deadpoets/secmem/blob/main/README.md#what-version-1-promises).

## Use

```sh
go vet -vettool=$(command -v secmem-lint) ./...
go vet -vettool=$(command -v secmem-lint) -strict ./...   # plus the opt-in checks
go vet -vettool=$(command -v secmem-lint) -cnsa20 ./...   # calls outside CNSA 2.0, see below
```

It exits non-zero when it finds anything. `go vet` forwards flags it does not
own to the vettool, so the analyzer's `-strict` and `-cnsa20` are passed as
written.

## What it looks at

A check runs on every call of a borrowing accessor whose closure it can resolve
to a body:

- a func literal written inline — `buf.WithBytes(func(b []byte) { ... })`;
- a local variable assigned **exactly once** to a func literal —
  `fn := func(b []byte) { ... }; buf.WithBytes(fn)`;
- a function declared at package level **in the same package** —
  `buf.WithBytes(leak)`, including a generic one (`func leak[T ~[]byte](b T)`)
  passed by name or explicitly instantiated (`leak[[]byte]`): the borrowed
  parameters are decided on the signature instantiated at the call, where `T`
  is a `[]byte`.

The accessor itself may be called directly, as a method expression
(`(*secmem.SecureBuffer).WithBytes(buf, fn)`), or through a local variable
holding the method value — bound once (`f := buf.WithBytes; f(...)`), or bound
several times to borrowing accessors of several receivers (the closure is
borrowed whichever runs, so its escapes are checked; only the receiver's
identity is unknown, so the reentrancy check stays silent). The receiver must
be a secmem / secmem-crypto type, **or** an interface whose `WithBytes` /
`WithBytesErr` / `WithScalar` / `WithSeed` / `WithDER` has the borrowing shape
(one func parameter taking a `[]byte`) — that heuristic exists because a
`*SecureBuffer` behind an interface is still the buffer; a concrete type from
another package with a look-alike method is not matched.

A **borrowing wrapper** counts as an accessor too: a function or method that
forwards one or more of its func parameters, unchanged, each as the closure
of a borrowing accessor (or of another such wrapper), and otherwise uses them
only in a comparison with `nil` —

```go
func withPassphrase(cfg *Config, fn func([]byte) error) error {
	if cfg == nil || cfg.Passphrase == nil {
		return ErrDestroyed
	}
	return cfg.Passphrase.WithBytesErr(fn)
}
```

— so the closures written at its call sites (`withPassphrase(cfg, func(p
[]byte) error { ... })`) are checked exactly as if passed to `WithBytesErr`,
and `-strict` does not report the forwarding line as unresolvable. A wrapper
that forwards several parameters has every one of their arguments checked at
each call site (and, under `-strict`, each one it cannot resolve reported). The
analysis is per package, but its result is exported as a `go/analysis` fact,
so a wrapper is recognised in the packages that import it. A parameter the
wrapper also calls, stores, or wraps in a new literal is not forwarding; in
the last case the new literal is what is borrowed, and it is checked. The
reentrancy check is silent at a wrapper's call sites, since the buffer it
borrows is not named there.

Anything else — a closure returned by a call (`buf.WithBytes(wrap(fn))`), a
method value or struct field passed as the closure, a closure variable
assigned more than once, a function from another package — is **not
checked**, and neither is a literal passed through a variable that is a
borrowing method value on some assignments and something else on others.
Default mode is silent about both; `-strict` reports them ("borrowed closure
is not a function literal and cannot be checked", "closure passed through a
variable that is sometimes a borrowing method value and sometimes not") so a
project can see where its coverage ends.

Inside a resolved body the analyzer tracks the borrowed `[]byte` parameters
(by resolved type, so `type raw = []byte` counts) as **tainted**, and
propagates taint to every local declared inside the closure that is assigned a
tainted value: an alias or sub-slice, an element, a conversion (`any(b)`,
`[]byte(b)`), a composite holding it (`holder{b}`, `[]any{b}`,
`map[string][]byte{"k": b}`), `&`, `append` / `copy` into local memory,
`unsafe.String` / `SliceData` / `Slice` / `Pointer`, `reflect.ValueOf`,
`bytes.NewReader` / `NewBuffer` / `strings.NewReader` / `bufio.NewReader` /
`io.NopCloser` / `context.WithValue` (which retain their argument), the
`bytes` / `slices` helpers that return a **window onto the same bytes**
(`bytes.TrimSpace` / `Trim*` / `Cut*` / `Split*` / `Fields*` / `Lines` /
`*Seq`, `slices.Clip` / `Grow` / `Delete*` / `Compact*` / `Insert` /
`Replace`), the element variable of a `range` over any tainted operand (slice,
array, string, map) and the received value of a `range` over a tainted channel,
the variables of a `range` over a tainted iterator function — the sole variable
of `for v := range seq`; of `for k, v := range seq2`, `v` always and `k` only
when its type is a `byte` or can otherwise hold bytes, so an integer index key
stays clean — the variable a type switch binds over a tainted value
(`switch t := v.(type)`: `t` is `v` again in every clause, except one whose
case is a plain number or bool), a method call on a tainted value, or a func
literal that captures one. Lengths, comparisons and the address as a `uintptr`
are not tainted, and neither is a count, a bool or an error that a call returns.

## Checks

Default (always on):

| # | Flags |
|---|---|
| E1 | `string(tainted)` — a heap string is immutable and can never be wiped, wherever it goes |
| E2 | `append(dst, tainted...)` or `append(dst, tainted)` where `dst` is memory outside the closure, or a whole borrowed slice, which has no room for more; `copy(dst, tainted)` likewise |
| E3 | a tainted value assigned to a variable declared outside the closure, to a struct field, map or slice element, or pointer target whose storage is outside the closure (see the aggregate rule below) — by an assignment or by a `range` clause written with `=` (`for _, outer = range [][]byte{b}`); sent on a channel; returned from the closure, as a return operand (`return &myErr{b}`) or by being stored in one of the closure's **named results** (`err = &myErr{b}; return`, also from a deferred literal — reported at the store, and not cleared by a later overwrite); or handed to a goroutine (`go f(b)`, `go func() { ... b ... }()`); `panic(tainted)` |
| E4 | a tainted value in **any** argument position of a known sink — or as the **receiver** of a sink method, also one promoted from an embedded field (`s.Printf` where `s` embeds `*log.Logger`) — see the table in [`sinks.go`](sinks.go): `fmt`'s print / format / append functions, `log`, `log/slog` (package functions including `slog.With`, `slog.Any` / `String` / `Group`, and `*Logger` methods including `With`), `testing.T` / `B` / `F` / `TB` log methods, `encoding/json` / `xml` / `gob` decoders, `encoding/json/v2.Unmarshal`, `encoding/pem.Decode`, `json.Marshal` and the `Encoder.Encode` methods of all three, `encoding/hex` / `base64` / `base32` / `pem` encoders, the `bytes` / `slices` helpers that return a **heap copy** (`Clone`, `Concat`, `Join`, `Repeat`, `bytes.ToUpper` / `ToLower` / `ToTitle` / `Title` / `Map` / `Replace` / `ReplaceAll` / `ToValidUTF8` / `Runes`), `math/big.Int.SetBytes` / `SetString`, `os.WriteFile`, `Write` / `WriteString` on `*bytes.Buffer`, `*strings.Builder`, `*bufio.Writer` and `*os.File`, the retaining stores `sync.Map.Store` / `LoadOrStore` / `Swap` / `CompareAndSwap` and `Store` / `Swap` / `CompareAndSwap` on `atomic.Value` / `atomic.Pointer`, and the stdlib / `x/crypto` ciphers, key parsers and KDFs that copy the key into heap state (`aes.NewCipher`, `chacha20poly1305.New`, `hmac.New`, `ed25519.NewKeyFromSeed`, `ed25519.PrivateKey.Sign` / `Seed`, `x509.Parse*PrivateKey`, `tls.X509KeyPair`, `ecdsa.ParseRawPrivateKey`, `mlkem.NewDecapsulationKey768` / `1024`, `ecdh.Curve.NewPrivateKey`, `hkdf` / `pbkdf2` / `scrypt` / `argon2` / `bcrypt`, …). A sink's result is not tainted again: one leak, one finding. Also, **anywhere** — no closure needed — `SecureBuffer.ExposeString`, called or taken as a method value or expression (also through an interface with its shape): it is the immutable heap string E1 reports, made inside the library. A deliberate egress is one `//secmem:allow reason` line at a reviewed boundary |
| E5 | `CopyOut`, or `copy` or `append` of a tainted value, into a slice or array that the same function made and never wipes. A copy that also leaves the closure is reported once, where it leaves. Wiping means `secmem.SecureWipe`, `clear`, a loop that stores zeros, a function or method whose name starts with wipe, zero, bzero, clear, cleanse, scrub or erase (`secure`, `mem`, `must` or `explicit` may stand in front; a method counts only if it takes no argument), or handing the slice to `NewBuffer` or `NewSecret`, which wipe their input. A `defer secmem.SecureWipe(x)`, or of any other wipe function, before `x = append(x, …)` does not count: it gets only the length `x` has at the `defer`. `defer secmem.SecureWipe(x[:cap(x)])` counts, and so does the plain form when the append writes inside that length, as `append(x[:0], …)` does. A destination that came from elsewhere (a parameter, a field, a call result, another buffer's borrow) is not reported. `_test.go` files are covered only with `-strict` |
| R1 | a lock-taking secmem or secmem-crypto method called on the **same** buffer or key inside its own closure, synchronously. The borrowing and mutating methods take the buffer lock and are not reentrant; the read-only inspectors (`Len`, `MappedLen`, `IsSealed`, `IsDestroyed`) deadlock too once a writer is queued, because the lock is writer-preferring. A secmem-crypto key borrows its own buffer for every operation that needs the private half, so inside `WithSeed` / `WithScalar` / `WithDER` the same key's `Sign`, `SignMessage`, `SharedSecret`, `ConstantTimeEqual`, `Decapsulate`, `Seal`, `Unseal`, `MarshalOpenSSHPrivateKey*`, `MarshalPKCS8PrivateKey*` and `Destroy` are flagged; `Public`, `PublicKey`, `Equal` and `EncapsulationKeyBytes` read the public half captured at construction and are not. Methods are classified per type in [`reentrancy.go`](reentrancy.go) (a test fails for an exported method of these types that is not classified); through an interface value the method name decides. The receiver is matched by identity through field chains, embedded-field promotions (`e.Len()` and `e.SecureBuffer.Len()` name the same buffer), local aliases bound once (`b2 := buf`) and method values bound once (`l := buf.Len`). The buffer `Secret.Buffer` returns counts as the Secret. Also `secmem.WipeAllSecrets` inside a borrow of any buffer or key: it waits for that borrow to end |
| R2 | inside an `ArenaSlot` borrow: `Release` on the same slot, and `Destroy` / `ReadOnly` / `ReadWrite` on the slot's arena (they take the arena's exclusive lock, which the borrow holds for reading — a certain deadlock). The arena is known when the slot came from `slot, err := arena.Acquire()` in the same function; otherwise default mode is silent and `-strict` reports the call as unresolvable. `Acquire` and `LiveCount` take only the allocation mutex and are fine |
| L2 | a call that ends the process while a deferred `Destroy`, `ArenaSlot.Release` or `WipeAllSecrets` is waiting to run: `os.Exit`, `syscall.Exit`, `log.Fatal*`, the fatal calls of logrus, zap and klog, and functions that always end in one, also in other packages. Deferred calls do not run then, so the secret is not wiped: it stays in RAM until the kernel clears the page to reuse it. Return an error and exit after the function has returned, or call `secmem.WipeAllSecrets` first (not inside a borrow, where it would deadlock). `t.Fatal` runs deferred calls and is not reported. Panics are not covered |

What is deliberately **not** flagged:

- `copy` / `append` into another borrowed slice (the decrypt-into pattern,
  nested either way round), and writes into the borrowed slice itself. This is
  the recommended idiom. A window onto the other slice is fine too, if the closure that
  borrows `b` declares it: `out := q[:0]; out = append(out, b...)`. Make the other buffer large enough: an append
  that has to grow moves the secret to the heap, and the analyzer does not see that. An
  append to a whole borrowed slice, `append(q, b...)`, always has to grow and is reported
  under E2;
- a copy into memory made inside the closure is not reported as *leaving* it: a
  local slice / map / pointer whose every value is a fresh allocation (`make`,
  `new`, a literal, `&local`), or an array or struct value declared there. It is
  still ordinary Go memory, so wipe it with `defer secmem.SecureWipe(x)`. If you
  append to it, use `defer func() { secmem.SecureWipe(x) }()`, and make it large
  enough first: an append that has to grow leaves the old copy behind. E5
  reports a missing wipe only for a slice or array held in a local variable or
  in none, not for one held in a field or an element, or filled byte by byte.
  The **aggregate rule**: a local struct or array
  value's own storage is inside, so `copy(arr[:], b)` and `s.tag[0] = b[0]`
  are clean; but a slice, pointer or map *held in* one of its fields or
  elements is wherever that reference points, so `copy(s.buf, b)` is inside
  only when every value ever stored at `s.buf` — by the initialiser, a
  literal, or an assignment to the field — is fresh (or a borrowed slice),
  and outside after `s.buf = callerSlice`, `arr[0] = out`,
  `q := pholder{p: outp}`, or once `arr[:]` has been taken (the slice can
  write `arr`'s elements);
- `w.Write(b)` on an `io.Writer`, `io.Reader` or `net.Conn` interface value:
  writing the secret to a connection is the egress the program exists for, and
  the analyzer cannot tell a socket from a `bytes.Buffer` behind the interface.
  Name the concrete type to be told;
- a func literal that calls the buffer but is only assigned, returned, launched
  with `go`, or given to `time.AfterFunc` or `context.AfterFunc` — it runs after
  the lease, not inside it;
- `len(b)`, `cap(b)`, comparisons, and the slice's address as a `uintptr`.

Strict (`-strict`, opt-in — heuristic and higher-noise):

| # | Flags |
|---|---|
| L1 | a locally constructed secmem / secmem-crypto value that has a `Destroy` — a `SecureBuffer`, `SecureArena` or `Secret`, a key or signer, the `Signer` a parser returns, an Argon2 workspace or pool — bound by `x, err := secmem.NewBuffer(…)` or `var x, err = secmem.NewBuffer(…)`, that is never `Destroy`ed and never handed off (returned or passed on) — add a `defer x.Destroy()` |
| L2 | also: an exit while a secret is live that has no deferred `Destroy`, and an exit in a goroutine or handler, where the order is unknown |
| E5 | also in `_test.go` files |
| N1 | a secret-named identifier (`password`, `token`, `apiKey`, …) held in a plain `string` rather than a `*secmem.SecureBuffer` |
| — | a borrowing closure the analyzer cannot resolve, a closure passed through a variable that is only sometimes a borrowing method value (both above), and an arena method inside a slot borrow whose arena it cannot identify |

## CNSA 2.0

`-cnsa20` is for code that has to keep to CNSA 2.0, the list the NSA sets for US
national security systems. It reports each call to a secmem-crypto function
whose algorithm is not on the list. It is off by default and independent of
`-strict`. Outside those systems the reported algorithms are sound.

| Reported | Named as replacement |
|---|---|
| Ed25519, ECDSA and RSA keys; ML-DSA-44 and -65 | ML-DSA-87 |
| X25519 and ML-KEM-768 | ML-KEM-1024 |
| `HMACSHA256Into`, `HKDFSHA256Into`; `HMACInto` and `HKDFInto` with a hash other than SHA-384 or SHA-512 | the SHA-384 and SHA-512 helpers |
| a PKCS#8 file written with PBKDF2-HMAC-SHA-256 or scrypt | `PKCS8PBKDF2SHA512` |
| an OpenSSH file with a passphrase (bcrypt_pbkdf) | none, the format has no other |
| Argon2 and bcrypt_pbkdf | none, the list has no password hash |

ECDSA P-384 and RSA from 3072 bits are reported too. The finding adds that they
are in CNSA 1.0, the list before.

```text
secmem-lint: GenerateEd25519Signer: Ed25519 is not in CNSA 2.0; use GenerateMLDSASigner with mldsa.MLDSA87()
```

A replacement is a different algorithm: the other side has to support it too,
and ML-KEM is not a drop-in for a Diffie-Hellman exchange.

Not reported, because the source does not tell: the key a parser finds in a file
(`ParseX25519Key` is reported, it reads nothing else), the signer given to
`AsSSH`, the cipher given to `OpenInto` and `SealFrom`, the key length in
`WithAESGCM` (16- and 24-byte keys are not on the list), and a hash, ML-DSA set
or key-file KDF that comes from a parameter, a field or a variable written more
than once. Calls to Go's own packages, functions passed as values, and TLS and
SSH settings are not looked at. No findings does not mean that a system meets
the NSA's requirements.

## Suppress a finding

Say why the finding is acceptable, at the end of the reported line or alone on
the line directly above:

```go
buf.WithBytes(func(b []byte) {
    stored = string(b) //secmem:allow the caller owns the copy and wipes it

    //secmem:allow the caller owns the copy and wipes it
    stored = string(b)
})
```

The reason is required. Without one the finding stays and says so. The directive
covers one line. Write it without a space after the slashes; gofmt leaves it as
it is, and golangci-lint does not read it. If the line already carries another
tool's `//nolint:gosec`, put the directive on the line above.

`//nolint:secmem-lint`, and a list that names `secmem-lint` or `all`, on the
reported line work too, but golangci-lint warns about `secmem-lint` as an
unknown linter. A bare `//nolint` does not suppress a finding: it was usually
written for another tool. The finding then says that it does not count. Neither
does a list that names other linters only.

## Why `json.Unmarshal` is reported

`json.Unmarshal` on a borrowed document copies every plain `string` and `[]byte`
field to the heap, where nothing wipes it. A field whose `UnmarshalJSON` calls
`secmem.NewSecret` does not leave such a copy: it gets the document's own bytes,
and `NewSecret` wipes them there. The linter reports the call even when the
destination has such a field, because it cannot tell whether a plain field
beside it holds a secret, and it does not read what `UnmarshalJSON` does. If
every field that holds a secret has one, the finding is false for your type.
Suppress it, and say so:

```go
//secmem:allow Token takes its bytes into secure memory; User is not secret
```

## Scope and limits

This is a tripwire at the altitude of `go vet`, over a **bounded set of
shapes** inside one closure body. It does not prove non-escape, and it is
silent — by default — wherever it cannot decide. Specifically it does **not**:

- follow the slice into a function you call: `keep(b)` is not reported, and
  a value that call returns is not tainted (the exception is the sink table
  and the retaining constructors listed above). Interprocedural analysis is
  out of scope; keep the helpers that touch borrowed bytes small enough to
  read;
- see into a closure it cannot resolve (call results, method values and
  fields passed as the closure, closure variables assigned more than once,
  other packages), or check a literal passed through a variable that is only
  sometimes a borrowing method value — `-strict` names them;
- flag a write through a local slice, map or pointer whose provenance it
  cannot see — bare, or held in a field or element of a local struct or array
  value: if every value ever stored there is not provably fresh (or a
  borrowed slice), a write through it is reported as **outside**, so an alias
  of outer memory is caught at the cost of a possible false positive on an
  unusual scratch buffer. Not followed, and therefore outside: a reference
  reached through a pointer, slice or map (`p.buf`, `hs[i].buf`, `*pp`), a
  struct copied from another variable (`l := m`), and the fields of a value
  whose address has been taken (`&s`, a slice of it — `arr[:]` is
  `(&arr)[:]`, so whoever holds the slice can write `arr`'s elements — or a
  pointer-receiver method call or method value on `s` — `s.m()`, `f := s.m`,
  `apply(s.m, x)` — since each is `(&s).m`). The remedy for such a false
  positive is to declare the scratch memory inside the closure as a local
  value or an array (`var a [32]byte; defer secmem.SecureWipe(a[:]);
  copy(a[:], b)` — slicing a byte array to write into its own storage is
  fine), or as a fresh slice held directly in a local
  (`t := make([]byte, n)`), wiped the same way, or in a field of a local struct value
  (`s.buf = make([]byte, n)`), not behind a pointer, slice or map
  (`p := &holder{…}`, `ss[0]`, `m["k"]`), in the aggregate that is written
  through, and not to take its address. Two common shapes are reported this way
  although nothing leaves: a second variable for a part of a local slice
  (`body := frame[4:]; copy(body, b)`; write `copy(frame[4:], b)`), and a slice
  that a function returned (`frame := binary.BigEndian.AppendUint32(nil, n)`;
  `make` the frame and use `PutUint32`);
- see a sink called through a dot import or a function variable, a lock taken
  inside a local closure that is called by name, an error that a method builds
  from the secret, or whether a wipe runs after the copy and on every path. An
  array reset by assigning a zero value (`d = [32]byte{}`) is not seen as wiped:
  use `clear(d[:])`. Neither are slices wiped in a loop over a list of them
  (`for _, s := range [][]byte{x, y} { secmem.SecureWipe(s) }`): wipe each by
  name;
- report an append of public bytes to the borrowed slice itself: `append(b, '\n')`
  always copies the whole secret to the heap. Make a buffer that is one byte larger and
  copy into it;
- see that a window belongs to a borrowed slice if it is declared in the closure around
  the one that copies: `out := q[:0]` there and `append(out, b...)` in the inner closure
  is reported although nothing leaves. Use `q[:0]` directly, or declare `out` inside;
- report the copy that a conversion to an array makes: `k := [32]byte(b)` and
  `k := *(*[32]byte)(b)` leave the secret in `k`. Wipe it with
  `defer secmem.SecureWipe(k[:])`;
- report a key that is read from a file straight to the heap, because no borrow
  is involved: `tls.LoadX509KeyPair`, or `os.ReadFile` followed by
  `x509.ParsePKCS8PrivateKey`;
- know whether the closure waits for a function given to `sync.WaitGroup.Go` or
  `errgroup.Group.Go`. R1 treats it as run inside the closure, which is wrong
  when nothing there waits for it;
- report every exit that skips a wipe: not when only a `defer
  secmem.SecureWipe(b)` is waiting, not when the wipe is in a method of
  another package's type, and not for a function of another package that only
  sometimes exits;
- report every heap copy the library makes for you: `WriteTo` into a
  `bytes.Buffer`, and `CopyOut` into a slice the caller passed in, are not
  covered;
- cover reflection or unsafe beyond the shapes listed: `reflect.ValueOf(b)`,
  `unsafe.String` / `SliceData` / `Slice` / `Pointer` are tracked as aliases,
  but a value laundered through further reflection or an `unsafe` pointer
  arithmetic is not;
- flag an interface-typed writer (`io.Writer`, `net.Conn`), a hash
  (`sha256.Sum256(b)`), or a `defer` — a deferred call runs before the closure
  returns, inside the lease;
- reason about another goroutine reading the buffer, about a different slot
  of the same arena borrowed inside a slot borrow, or about receivers written
  as index expressions or call results (`bufs[i]`, `getBuf()`) or reached
  through a method value bound to several receivers, whose identity it
  declines to guess.

A finding can be a false positive (see the provenance item above), and a missing
finding is not evidence of safety.

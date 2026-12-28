# Common pitfalls

These mistakes compile, look fine, and defeat the protection.
[`secmem-lint`](https://github.com/deadpoets/secmem/tree/main/secmem-lint) catches the common shapes of the first two. It does
not catch every shape, and its README lists the ones it does.

Each entry is the mistake, why it defeats the protection, and the correct
form. The code is for `v1.0.0-rc.7`; `v0.8` [differs in some
places](upgrading-to-v1.md).

## 1. Letting the secret slice escape the borrow

This is the most important one.

```go
// BAD — the slice outlives the borrow, or its bytes are copied to the heap.
var leaked, copied []byte
buf.WithBytes(func(b []byte) {
    leaked = b                     // an alias: crashes or reads zeros later
    copied = append(copied, b...)  // a heap copy: never locked, never wiped
})
```

```go
// GOOD — do the work inside the closure; nothing secret leaves it.
buf.WithBytes(func(b []byte) {
    use(b)
})
// If you must move bytes out, copy them into ANOTHER SecureBuffer, never a []byte.
```

Why it matters: an alias kept past the closure points at memory that is later
closed, wiped or unmapped, so using it reads zeros or crashes the process. A
copy is worse: it sits on the Go heap, unlocked and never wiped, because the
collector does not zero what it frees. `secmem-lint` flags assignment-out,
return, `append`, `copy` into outer memory, channel sends, capture-by-goroutine,
and the borrowed slice wrapped in a conversion, composite or closure; it does
not follow the slice into a helper you call. Run it in CI.

## 2. Converting the secret to a string

```go
// BAD — string(b) copies the secret onto the heap as an immutable value you
// can never wipe (you must not mutate a Go string).
s := string(b)
```

```go
// GOOD — if you need a string-shaped read, use ExposeString, understand it
// snapshots under the read lock, and keep its lifetime as short as possible;
// prefer staying in []byte inside WithBytes.
str, err := buf.ExposeString() //secmem:allow reviewed: the driver takes only a string
```

Why it matters: strings are immutable in Go, so a secret-turned-string can
never be zeroed and lingers until the GC reclaims it. `ExposeString` exists
for the cases that truly need it and documents the trade-off; reaching for
`string(b)` yourself is the silent version. secmem-lint reports both, so each
string egress is a suppressed line someone reviewed.

## 3. Printing or logging the secret type the "obvious" way

```go
// This is actually SAFE — Secret/SecureBuffer redact themselves.
log.Printf("token = %v", secret)     // -> token = [REDACTED]
slog.Info("auth", "token", secret)   // -> token=[REDACTED]
```

```go
// BAD — logging the EXPOSED bytes bypasses the redaction entirely.
buf.WithBytes(func(b []byte) {
    log.Printf("token = %s", b)      // prints the real secret
})
```

Why it matters: the redaction lives on the wrapper type, not on the bytes.
The moment you borrow the raw bytes and hand *those* to a formatter, you have
opted out. For defense in depth on everything else your program logs, route
`slog` through [`redact.NewHandler`](../redact/) so credential-shaped strings, and
any attribute whose *key* is credential-shaped (`password`, `token`, `api_key`,
…) whatever its value looks like, are sanitized even when they reach the log
by another path. It is a backstop. These still get through: a value split
from its key across two attributes, a value after a space only
(`--password hunter2`), an unescaped `/` or `#` in a URL password, and a secret
under an innocent key with no recognizable shape. The package documentation has
the full list.

## 4. Forgetting to Destroy (or Destroying at the wrong time)

```go
// BAD — no Destroy; relies on the garbage-collection cleanup, which wipes late
// and only if the program runs long enough for the collector to notice.
buf, _ := secmem.NewEmptyBuffer(32)
useThenDrop(buf)
```

```go
// GOOD — deterministic teardown.
buf, err := secmem.NewEmptyBuffer(32)
if err != nil { return err }
defer buf.Destroy()

// BETTER for a scoped secret — Scope destroys it for you on every path.
secmem.Scope(32, func(buf *secmem.SecureBuffer) error {
    return useThenDrop(buf)
})
```

Why it matters: `Destroy` is the deterministic wipe. The garbage-collection
cleanup and `InstallTerminationWipe` (SIGINT and SIGTERM, if you install it) are
backstops. Neither runs, and nor do deferred calls, when the process ends by
`os.Exit`, `log.Fatal`, SIGKILL, the OOM killer or a fatal runtime error. A panic
that nothing recovers runs the deferred calls of its own goroutine only. After
any of these the bytes stay in RAM until the kernel clears the page to reuse it.
Two of them you can avoid:

- **`os.Exit` and `log.Fatal`:** return an error to `main` instead, or call
  `secmem.WipeAllSecrets()` first. This includes a `log.Fatal(err)` a few lines
  below `defer key.Destroy()`. `secmem-lint` reports it (rule L2, new in
  v0.8.0).
- **Closing the terminal**, which sends SIGHUP. A command-line program should ask
  for it: `secmem.InstallTerminationWipe(syscall.SIGINT, syscall.SIGTERM,
  syscall.SIGHUP)`. It is not a default, because services often reload on SIGHUP,
  and because it ends a program started with `nohup`.

`Destroy` works on sealed and read-only buffers — it restores write
access internally before wiping — so you do not need to `Unseal`/`ReadWrite`
first.

## 5. Mutating a read-only or sealed buffer

```go
// BAD — after ReadOnly(), a write returns ErrReadOnly; after Seal(), any
// access returns ErrSealed. Ignoring the error and assuming the write
// happened corrupts your logic (the buffer is unchanged).
buf.ReadOnly()
buf.SetByteAt(0, 0xFF)               // returns ErrReadOnly; nothing written
```

```go
// GOOD — restore the state you need, and check the error.
if err := buf.ReadWrite(); err != nil { return err }
if err := buf.SetByteAt(0, 0xFF); err != nil { return err }
```

Why it matters: `ReadOnly` and `Seal` are protections you asked for; the
mutating methods refuse rather than silently succeeding (and rather than
faulting on the protected page — see design.md). Always check the returned
error; a refused mutation that you treat as done is a logic bug.

The refusal covers the *methods*. It cannot cover a write you make through the
slice a borrow hands you:

```go
// BAD — the page is PROT_READ; this is not an ErrReadOnly, it is a SIGSEGV.
buf.ReadOnly()
buf.WithBytes(func(b []byte) {
    b[0] = 0xFF                      // faults the process
})
```

No supported OS has sub-page protection, and `WithBytes` cannot know what your
closure will do with the slice, so the fault is the OS's answer, not the
library's. While a buffer or arena slab is read-only, treat every borrowed slice
as read-only too; call `ReadWrite` first if the closure writes.

## 6. Deriving keys into a plain []byte

```go
// BAD — the derived key lands on the heap; you now have to remember to wipe
// it, and probably won't. And the key is the least of it: x/crypto's Argon2
// also leaves its whole working state behind — the 64 MiB matrix, the
// pre-hash one step from the password, per-goroutine scratch on stacks no
// wrapper can reach, and a BLAKE2b digest still holding the raw password.
key := argon2.IDKey(pw, salt, t, m, p, 32)
```

```go
// GOOD — derive straight into secure memory (secmem-crypto).
key, err := secmem.NewEmptyBuffer(32)
if err != nil { return err }
defer key.Destroy()
if err := secmemcrypto.Argon2DeriveInto(pw, salt, key); err != nil { return err }
```

Why it matters: a KDF's output is as sensitive as the key it produces.
`secmem-crypto`'s `*Into` helpers write the derived material directly into a
`SecureBuffer` so it is never a heap `[]byte` you have to clean up by hand.
See [`examples/password-login`](https://github.com/deadpoets/secmem/tree/main/examples/password-login) for the full flow.

The same goes for copying a secret out of its buffer:

```go
// BAD — dst is ordinary memory, and nothing wipes it.
dst := make([]byte, key.Len())
_, err := key.CopyOut(dst, 0)
```

```go
// GOOD — use the bytes where they are.
err := key.WithBytesErr(func(b []byte) error { return use(b) })
```

If an API needs its own slice, add `defer secmem.SecureWipe(dst)` right after
`make`. `secmem-lint` reports a `CopyOut` with no wipe (rule E5, new in
v0.8.0).

That is right for a slice that has its full length from the start. For one that you
fill with `append` it wipes nothing: Go evaluates `dst` at the `defer`, when the slice is
still empty. Wrap the call in a function:

```go
// BAD — SecureWipe gets the empty slice.
msg := make([]byte, 0, 64)
defer secmem.SecureWipe(msg)
```

```go
// GOOD — reads msg when the function ends. Make the capacity large enough: when an
// append has to grow the slice, the old array stays behind and is not wiped.
msg := make([]byte, 0, len("Bearer ")+len(b))
defer func() { secmem.SecureWipe(msg) }()
msg = append(msg, "Bearer "...)
msg = append(msg, b...)
```

## 7. Comparing secrets with `==` or `bytes.Equal`

```go
// BAD — early-exit comparison leaks, via timing, how many leading bytes
// matched.
if bytes.Equal(candidate, stored) { ... }
```

```go
// GOOD — constant-time comparison.
ok, err := buf.ConstantTimeEqual(candidate)
```

Why it matters: authentication comparisons on secret material must not reveal
match length through timing. `SecureBuffer.ConstantTimeEqual` (and
`Secret.ConstantTimeEqual`) compare in constant time. Check the error first: it
means that nothing was compared, for example because the buffer is sealed. Up to
`v1.0.0-rc.5` the `Secret` form returns only the bool, which is then false.

From `v1.0.0-rc.7` on, `==` on two `Secret` values does not compile, and a `Secret` cannot
be a map key. Before that it compiles, and compares which buffer they hold and not the
contents, so two equal passwords are different. `s.Buffer().IsDestroyed()` tells whether a
`Secret` can be used. It is true for one that was never set, and also after `Destroy` and
`WipeAllSecrets`, so do not take it for "no password configured".

`reflect.DeepEqual` is no substitute. On two values that hold a `Secret` or a
`SecureBuffer` it compares identity: two buffers with equal contents are
different. Up to `v1.0.0-rc.6` and `v0.8.4` it ended the process when the
contents were equal. Compare the other fields yourself, and the secret with
`ConstantTimeEqual`.

## 8. Handing a token to an HTTP client as a string

```go
// BAD — the token is now a heap string held by the client for the life of
// the process: unlocked, unwiped, in every core dump.
token, _ := buf.ExposeString()
client := api.NewClient(token)
```

```go
// GOOD — inject per request from the SecureBuffer; the transport holds no
// string between requests. net/http does keep copies: see below.
t, err := httpauth.NewBearer(buf, httpauth.WithHosts("api.example.com"))
if err != nil {
    return err
}
client := &http.Client{Transport: t}
```

Why it matters: every SDK takes the token as a `string` and keeps it, which
is pitfall 2 with the longest possible lifetime. `httpauth` holds no string
between requests, builds each one inside a `Scrub` window, and wipes the scratch
it was assembled from.

`net/http` does keep copies. Over HTTP/1.1 they stay until the next request on
that connection or its close. Over HTTP/2 they stay until other headers push the
token out, which can be the life of the connection. `Destroy` on the token does
not reach them. `ForceHTTP1` and `CloseIdleConnections` shorten this; the freed
copies are not wiped. Record it as a residual. The package doc has the details.

The constructors require a host
decision — `WithHosts`, or an explicit `WithAnyHost` — and fail with
`ErrNoHosts` without one: the transport sits below `http.Client`, so the
Client's rule of dropping `Authorization` on a cross-domain redirect does not
cover what is injected here, and with no host filter the credential follows
the redirect. The host filter is scheme-aware: the credential goes out over
https only, and a plain `http://` URL or an https→http redirect to a listed
host fails with `ErrInsecureScheme` rather than sending the token in the
clear — opt in per host with an `http://host` entry, or for all hosts with
`WithInsecureHTTP`.

List the port unless it is the default one. From `v1.0.0-rc.6` on, a request to a
listed host on another port fails with `ErrHostMismatch`, and the message says
which entry to add; before it, the request goes out without the credential. A token
held in a `Secret` is passed as `token.Buffer()`, also new in `v1.0.0-rc.6`.

On `v0.8` the call is `httpauth.NewBearer(buf, nil, "api.example.com")`, and
leaving the host out is **not** an error: the credential then goes to every host.

## 9. Leaving a secret inside a decoded document

```go
// BAD — the password is now a heap string, and the whole response body
// still holds it too; neither can be wiped.
body, _ := io.ReadAll(resp.Body)
var cfg struct {
    DBPassword string `json:"db_password"`
}
json.Unmarshal(body, &cfg)
```

```go
// GOOD — the field's type takes the raw token straight into secure memory,
// and the document itself lives in a buffer, so no copy is left behind.
type secretField struct{ secmem.Secret }

func (f *secretField) UnmarshalJSON(raw []byte) error {
    // raw is the quoted token, a sub-slice of the document being decoded.
    if len(raw) < 2 || raw[0] != '"' || bytes.IndexByte(raw, '\\') >= 0 {
        return errors.New("secret must be a plain JSON string")
    }
    _ = f.Destroy() // the key may occur twice; the last one counts
    var err error
    f.Secret, err = secmem.NewSecret(raw[1 : len(raw)-1]) // copies, then wipes its input in place
    return err
}

// Bound the read yourself: resp.ContentLength is -1 when the length is unknown.
const maxDoc = 64 << 10
doc, err := secmem.NewBufferFromReader(resp.Body, maxDoc+1) // Len() is the bytes read
if err != nil { return err }
defer doc.Destroy()
if doc.Len() > maxDoc { return errors.New("config document too large") }
var cfg struct {
    DBPassword secretField `json:"db_password"`
}
// Before the decode, which can fail after it has set the field. A closure,
// because a plain defer would copy the Secret while it is still empty.
defer func() { _ = cfg.DBPassword.Destroy() }()
if err := doc.WithBytesErr(func(b []byte) error { return json.Unmarshal(b, &cfg) }); err != nil {
    return err
}
```

Why it matters: `Secret` deliberately has no `UnmarshalJSON`, because a decoder
that lands plaintext on the heap would be doing pitfall 2 for you, invisibly. A
field type of your own makes the copy explicit and puts it where you want it.
Two details carry the weight. `json.Unmarshal` hands an `Unmarshaler` a
sub-slice of the input, so when the input is a buffer the token is read from
locked memory and `NewSecret` wipes that span in place; `json.NewDecoder`
instead reads into an internal buffer you can neither reach nor wipe, so it is
the wrong tool here. And `io.ReadAll` grows by doubling, leaving the abandoned
halves on the heap; read up to a fixed bound into a buffer, or into a `[]byte`
you own and `SecureWipe` afterwards. What is left: a value with JSON escapes
needs an explicit unescape, which is a heap transient at that call site; and
YAML and TOML decoders copy tokens internally, so a secret in those formats is a
residual to record, or a reason to deliver it through a file or descriptor
instead.

`Len()` in the example is what arrived. Before `v0.8.4`, and in `v1.0.0-rc.1` to `rc.5`,
`NewBufferFromReader` returns no error when the connection drops part-way. A
JSON document cut short does not parse, but a bare key read this way comes back
shortened: compare its length with what you expect. For a key of a known length use
`NewBufferFromReaderExact` (from `v1.0.0-rc.7` on), which refuses a short and a long
source.

`secmem-lint` reports the `json.Unmarshal` above as well, because it cannot tell
which plain fields are secret. Check that every secret field has its own
`UnmarshalJSON`, then suppress that line with a reason.

## 10. Writing to globals or caches inside a Scrub window

```go
// BAD — the window's stack and registers are erased on the way out; a
// global or a cache entry is reachable by definition, so it is exactly
// what survives.
var lastKey []byte

secmem.Scrub(func() {
    k := deriveOnStack(seed)
    lastKey = append([]byte(nil), k[:]...) // or: cache.Add(id, k[:])
})
```

```go
// GOOD — anything that must outlive the window goes into secure memory
// from inside it; the cache, if there is one, is keyed by public data.
secmem.Scrub(func() {
    k := deriveOnStack(seed)
    _, err = key.CopyIn(k[:], 0)
})
```

`CopyIn` returns an error and stores nothing if `k` is longer than the buffer. Before
`v1.0.0-rc.7` it stores the part that fits and returns no error; compare the count with
`len(k)` there.

Why it matters: `Scrub` wipes the stack band its callback used and clears the
vector and general-purpose registers, and under `GOEXPERIMENT=runtimesecret` the
runtime also erases heap allocated inside the window once nothing refers to it.
A global, a package-level cache, a `sync.Map` or `sync.Pool` entry still refers
to it, by design, and the `runtime/secret` contract says so: erasure does not
extend to globals written by the callback, nor, before Go 1.27, to goroutines it
starts. The same shape hides inside libraries. `crypto/ed25519`'s FIPS code
caches the private key it was given in a package-level structure no wipe can
reach, which is one reason `secmem-crypto` signs Ed25519 in place rather than
calling it. When a dependency caches what you hand it, either do not hand it the
key, or write the residual down.

## 11. Opting in to heap transients to make an error go away

```go
// BAD — a TLS server signs on every handshake. On a build without
// GOEXPERIMENT=runtimesecret each signature leaves unwiped copies of the
// scalar on the heap, so this key is effectively always there.
signer, err := secmemcrypto.ParsePrivateKey(file, secmemcrypto.AllowHeapTransients())
cert := tls.Certificate{PrivateKey: signer /* ... */}
```

```go
// GOOD — pick the option that actually keeps the key out of the heap: an
// Ed25519 key, which signs in place and is never refused. (For CNSA 2.0: an
// ML-DSA-87 key, which is not refused either; see cnsa.md.)
signer, err := secmemcrypto.ParsePrivateKey(ed25519File)
cert := tls.Certificate{Certificate: chain, PrivateKey: signer}
// A key that has to be ECDSA or RSA belongs in an HSM, a TPM or a KMS.
// GOEXPERIMENT=runtimesecret removes the refusal but not the copies: they
// are erased at the next garbage collection, and a busy signer makes new
// ones faster than that.
```

Why it matters: `ErrHeapTransients` is not a configuration hiccup, it is the
library telling you that an RSA or ECDSA key will be copied onto the heap on
every operation and that nothing on this build will erase the copies.
`AllowHeapTransients()` is right for a key that is loaded once and used rarely,
where the locked copy really is the only copy almost all of the time. For
anything that signs continuously it only hides the problem. Building with the
experiment helps little there, because the copies exist until the next
collection. If you pass the option, record it as a residual. The example [`Ed25519Signer`
(TlsClient)](https://pkg.go.dev/github.com/deadpoets/secmem/secmem-crypto#example-Ed25519Signer-TlsClient)
builds the `tls.Certificate`, and checks that the key and the chain belong together.
See also [the
`secmem-crypto`
README](https://github.com/deadpoets/secmem/blob/main/secmem-crypto/README.md#rsasigner-and-ecdsasigner-on-a-legacy-build).

## 12. Keeping a `cipher.AEAD` for the life of a session

```go
// BAD — the key is in a SecureBuffer, but the AEAD built from it holds the
// expanded key schedule on the heap for as long as the session lasts, and
// dropping it later leaves the schedule for the collector, unwiped.
var aead cipher.AEAD
_ = key.WithBytesErr(func(k []byte) error {
    block, _ := aes.NewCipher(k)
    aead, _ = cipher.NewGCM(block)
    return nil
})
```

```go
// GOOD — build the AEAD for each use; the schedule is wiped when the
// callback returns.
err := secmemcrypto.WithAESGCM(key, func(aead cipher.AEAD) error {
    return secmemcrypto.OpenInto(out, aead, nonce, ciphertext, ad)
})
```

Why it matters: `aes.NewCipher` expands the key into a heap object and
`cipher.NewGCM` copies that expansion into another, with a key-derived GHASH
table beside it. A long-lived AEAD is a long-lived copy of the key on the heap
no matter where the key itself is kept; a short-lived one is still a copy the
collector will not zero. Building per use costs a key expansion and the wipe:
about 2.4 µs to seal 1 KiB against 0.2 µs on a kept AEAD, measured by
`BenchmarkAESGCM`.

## 13. Reading a secret into a buffer that is too small

```go
// BAD — a 46-byte passphrase becomes its first 32 bytes, and err is nil.
buf, err := secmem.NewBufferFromReader(f, 32)
```

```go
// GOOD — ask for one byte more than the longest secret you accept, and refuse
// a buffer that is full.
const maxLen = 256
buf, err := secmem.NewBufferFromReader(f, maxLen+1)
if err != nil { return err }
if buf.Len() > maxLen {
    _ = buf.Destroy()
    return errors.New("secret is too long")
}
```

```go
// GOOD — for a key of a known length, from v1.0.0-rc.7 on: anything but exactly
// 32 bytes is an error.
key, err := secmem.NewBufferFromReaderExact(f, 32)
```

Why it matters: a passphrase, a token or a key file that is cut is a different
secret, accepted without a word. `NewBufferFromReader` does not report it, because
finding out takes one more read, which could wait for ever on a terminal or a pipe.
`SecureBuffer.ReadFrom` cuts in the same way. It also leaves the old bytes in place
behind a shorter input, so check the count it returns. `NewBufferFromReaderExact`
does take that extra read. Use it for a file or a response body, not for a pipe that
stays open, an endless source or a stream of several messages.

## 14. Copying a buffer with `NewBuffer`

```go
// BAD — NewBuffer wipes its input, and here the input is the first buffer. It now
// holds only zeros, and err is nil.
var second *secmem.SecureBuffer
err := first.WithBytesErr(func(b []byte) error {
    var err error
    second, err = secmem.NewBuffer(b)
    return err
})
```

```go
// GOOD — CopyIn leaves its input as it is.
second, err := secmem.NewEmptyBuffer(first.Len())
if err != nil { return err }
err = first.WithBytesErr(func(b []byte) error {
    _, err := second.CopyIn(b, 0)
    return err
})
if err != nil {
    _ = second.Destroy()
    return err
}
```

Why it matters: the first buffer still works afterwards, so the program goes on and signs
or encrypts under a key of zeros, without an error. If the buffer is read-only, the wipe
ends the process instead. `NewSecret` does the same. The copy does not take over the
options of the first buffer, nor its sealed or read-only state.

---

Run `go vet ./...` and [`secmem-lint`](https://github.com/deadpoets/secmem/tree/main/secmem-lint) in CI.

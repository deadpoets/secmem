// Package secmemlint provides a go/analysis analyzer that flags secret material
// escaping a secmem borrowing closure.
//
// secmem hands out a secret's bytes only inside a borrowing closure — the
// argument to SecureBuffer.WithBytes / WithBytesErr, ArenaSlot.WithBytes /
// WithBytesErr and Secret.WithBytes / WithBytesErr (and the WithScalar /
// WithSeed / WithDER accessors in secmem-crypto). The library documents one rule for that slice:
// it is valid ONLY for the duration of the closure and must not be stored,
// copied into an escaping value, sent to another goroutine, or otherwise
// allowed to outlive the call. This analyzer detects the common shapes in
// which code breaks that rule, so a misuse is found when the analyzer runs
// instead of leaking a secret to the GC heap at run time. go build does not run
// it: run it in CI. It checks a bounded set of
// shapes; it does not prove that nothing escapes.
//
// # What is resolved
//
// A check runs on every accessor call whose closure resolves to a body: a
// func literal written inline, a local variable assigned exactly once to a
// func literal, or a function declared at package level in the same package —
// including a generic one (func leak[T ~[]byte](b T)), passed by name or
// explicitly instantiated (leak[[]byte]), whose borrowed parameters are
// decided on the signature instantiated at the call. The accessor may be
// called directly, as a method expression
// ((*secmem.SecureBuffer).WithBytes(buf, fn)), or through a local variable
// holding the method value: bound once (f := buf.WithBytes), or bound several
// times to borrowing accessors of several receivers, in which case the
// closure is checked for escapes but the receiver's identity is unknown and
// the reentrancy check stays silent. The receiver must be a secmem /
// secmem-crypto type or an interface whose WithBytes-family method has the
// borrowing shape (one func parameter taking a []byte), or a borrowing
// wrapper: a function or method that forwards a func parameter, unchanged, as
// the closure of an accessor or of another wrapper, and otherwise only
// compares it with nil. A wrapper's call sites are checked as if they called
// the accessor — every forwarded parameter's argument, when a wrapper
// forwards more than one; the result is exported as a fact, so this holds in
// importing packages too. Anything else — a closure returned by a call, a
// method value or field passed as the closure, a closure variable assigned
// more than once, a function from another package, a literal passed through a
// variable that is a borrowing method value on some assignments and something
// else on others — is not checked; -strict reports it.
//
// Inside a body the borrowed []byte parameters are tainted, and taint
// propagates to every local declared inside the closure that is assigned a
// tainted value: aliases and sub-slices, elements, conversions (any(b),
// []byte(b)), composites holding it, &, append / copy into local memory,
// unsafe.String / SliceData / Slice / Pointer, reflect.ValueOf, the retaining
// constructors bytes.NewReader / NewBuffer / strings.NewReader / bufio.NewReader
// / io.NopCloser / context.WithValue, the bytes and slices helpers that return
// a window onto the same bytes (bytes.TrimSpace, Trim*, Cut*, Split*, Fields*,
// Lines and the *Seq iterators; slices.Clip, Grow, Delete*, Compact*, Insert,
// Replace), the element variable of a range over any tainted operand (slice,
// array, string, map) and the received value of a range over a tainted
// channel, the variables of a range over a tainted iterator function (the sole
// variable of for v := range seq; of for k, v := range seq2, v always and k
// only when its type is a byte or can otherwise hold bytes, so an integer index
// key stays clean), the variable a type switch binds over a tainted value
// (switch t := v.(type), in every clause but one whose case is a plain number
// or bool), method calls on a tainted value, and func literals that capture
// one. Of a call's results only those that can hold the bytes are tainted: not
// a count, a bool, or an error, so an error a method builds from the secret is
// missed.
// Lengths, comparisons and the slice's address as a uintptr are not tainted,
// and neither is the result of a sink: a leak is reported once, at the sink.
//
// # Checks
//
//   - string(tainted): a heap string can never be wiped.
//   - append(dst, tainted...) / append(dst, tainted) / copy(dst, tainted) where
//     dst is memory outside the closure.
//   - a tainted value assigned to a variable declared outside the closure, or
//     to a field / element / pointee whose storage is outside it, by an
//     assignment or by a range clause written with = (for _, outer = range x);
//     sent on a channel; returned from the closure, as a return operand or by
//     being stored in one of its named results (err = &myErr{b}; return, also
//     from a deferred literal); handed to a goroutine; or passed to panic.
//   - a tainted value in any argument of a known standard-library or x/crypto sink, or as
//     the receiver of a sink method, also one promoted from an embedded
//     field (the table in sinks.go): fmt, log, log/slog
//     (including the package-level slog.With) and testing log methods, the
//     encoding decoders, json.Marshal and the json / xml / gob Encoder.Encode
//     methods, the hex / base64 / base32 / pem encoders, the bytes / slices
//     helpers that return a heap copy (Clone, Concat, Join, Repeat, ToUpper,
//     ToLower, ToTitle, Title, Map, Replace, ReplaceAll, ToValidUTF8, Runes),
//     math/big.Int.SetBytes / SetString, os.WriteFile and the Write methods of
//     bytes.Buffer, strings.Builder, bufio.Writer and os.File, the retaining
//     stores of sync.Map, atomic.Value and atomic.Pointer, and the ciphers, key
//     parsers, KDFs and ed25519.PrivateKey methods that copy a key into heap
//     state. Interface-typed writers (io.Writer, net.Conn) are the intended
//     egress and are not flagged.
//   - SecureBuffer.ExposeString anywhere, closure or not: called, or taken as
//     a method value or expression (also through an interface of its shape).
//     It makes the heap string string(b) would, inside the library.
//   - SecureBuffer.CopyOut, or copy or append of a tainted value, into a slice
//     or array the function made itself and never wipes. Wiping is
//     secmem.SecureWipe, clear, a loop storing zeros, a function or method
//     whose name starts with wipe, zero, bzero, clear, cleanse, scrub or erase
//     (a method only if it takes no argument), or handing the slice to
//     secmem.NewBuffer or NewSecret. A defer secmem.SecureWipe(x), or of any
//     other wipe function, before x = append(x, ...) does not count: it gets
//     only the length x has at the defer. With x[:cap(x)] it counts, and also
//     when the append writes inside that length, as append(x[:0], ...) does.
//     A borrowed slice, a parameter, a field or another call's result is not reported, and neither is a _test.go file
//     (-strict reports those files too). A copy that also leaves the closure is
//     reported once, where it leaves.
//   - a call that ends the process, such as os.Exit or log.Fatal, while a
//     deferred Destroy (or arena slot Release, or WipeAllSecrets) is waiting:
//     the process ends without running it. Functions of the same package that
//     end the process are followed, and exported ones that always do are
//     recognised in importing packages. A Destroy or secmem.WipeAllSecrets on
//     the way to the exit clears it. A panic and t.Fatal are not reported,
//     because deferred calls run.
//   - a lock-taking secmem or secmem-crypto method called synchronously on
//     the SAME buffer or key inside its own closure, the receiver matched by
//     identity through field chains, embedded-field promotions (e.Len() and
//     e.SecureBuffer.Len() are the same buffer), single-assignment aliases and
//     method values. The read-only inspectors count too: the lock is
//     writer-preferring, so a nested read deadlocks once a writer is queued.
//     A secmem-crypto key borrows its own buffer to sign, agree, decapsulate
//     or marshal, so Sign, SignMessage, SharedSecret, Decapsulate, Seal,
//     Unseal and the Marshal methods inside the key's own WithSeed /
//     WithScalar / WithDER are flagged; Public, PublicKey, Equal and
//     EncapsulationKeyBytes read the cached public half and are not. The
//     buffer Secret.Buffer returns is the Secret. The methods are classified per type
//     (methodLocks in reentrancy.go); through an interface the name decides.
//   - inside an ArenaSlot borrow: Release on the same slot, and Destroy /
//     ReadOnly / ReadWrite on the slot's arena when the slot came from
//     slot, err := arena.Acquire() in the same function (they take the
//     arena's exclusive lock, which the borrow holds for reading).
//   - secmem.WipeAllSecrets called synchronously inside a borrow of any buffer
//     or key: it waits for that borrow to end.
//
// Not flagged, because it is the recommended idiom: copy or append into
// another borrowed slice (the decrypt-into pattern), also through a local window
// onto it that the same closure declares (out := q[:0]; out = append(out, b...)), and writes into the borrowed
// slice itself. Make the other buffer large enough: an append that has to grow
// moves the secret to the heap, and the analyzer does not see that. An append of
// borrowed bytes to a whole borrowed slice always has to grow, and is reported. An
// append of public bytes to one, append(b, '\n'), copies the secret to the heap
// too, and is not reported.
//
// Not flagged either: a func literal that calls the buffer but is only
// assigned, returned, launched with go, or given to time.AfterFunc or
// context.AfterFunc.
//
// A copy into memory made inside the closure (a local slice whose every value
// is a fresh allocation, or an array or struct value declared there) has not
// left it, but it is ordinary Go memory: wipe it with
// defer secmem.SecureWipe(x), or, if you append to it, with
// defer func() { secmem.SecureWipe(x) }(). Make it large enough before you
// append: an append that has to grow leaves the old copy behind. The check above reports a missing wipe only for a
// slice or array held in a local variable or in none; one held in a field or an
// element, or filled byte by byte, is not reported. A local struct or array value's OWN storage is inside, but a slice,
// pointer or map held in one of its fields or elements is wherever that
// reference points: copy(s.buf, b) is inside when every value ever stored at
// s.buf (by the initialiser, a literal or an assignment to the field) is fresh
// or a borrowed slice, and outside after s.buf = callerSlice or once arr[:]
// has been taken (the slice can write arr's elements).
//
// # Strict mode
//
// The -strict flag (off by default; `go vet -vettool=... -strict ./...`)
// enables the higher-noise, heuristic checks:
//
//   - a locally constructed secmem / secmem-crypto value with a Destroy — a
//     buffer, arena, Secret, key, parsed Signer, Argon2 workspace or pool —
//     bound by x, err := New…(…) or var x, err = New…(…), that is never
//     Destroyed and never handed off (returned or passed on): add a defer
//     Destroy().
//   - an exit while a secret the function made has no deferred Destroy and has
//     not been destroyed, and an exit in a function literal that runs at an
//     unknown time (a goroutine, a handler) while a deferred Destroy is waiting
//     around it.
//   - a secret-named identifier (password, token, apiKey, …) held in a plain
//     string rather than a *secmem.SecureBuffer.
//   - a borrowing closure the analyzer cannot resolve, a closure passed through
//     a variable that is only sometimes a borrowing method value, and an arena
//     method inside a slot borrow whose arena it cannot identify.
//
// # CNSA 2.0
//
// The -cnsa20 flag (off by default, independent of -strict; `go vet
// -vettool=... -cnsa20 ./...`) reports each call to a secmem-crypto function
// whose algorithm is not in CNSA 2.0, the list the NSA sets for US national
// security systems, and names the replacement if there is one. It is for code
// that has to keep to that list. Outside those systems the reported algorithms
// are sound.
//
// Reported are Ed25519, X25519, ECDSA and RSA keys, ML-KEM-768, ML-DSA-44 and
// ML-DSA-65, HMAC and HKDF with a hash other than SHA-384 or SHA-512, Argon2,
// bcrypt_pbkdf, and a key file written with PBKDF2-HMAC-SHA-256, scrypt or
// bcrypt_pbkdf. For ECDSA P-384 and for RSA from 3072 bits the finding
// adds that they are in CNSA 1.0, the list before. A key is reported where it is made or, for
// X25519, parsed, not at each use.
//
// Not reported, because the source does not tell:
//
//   - what ParsePrivateKey and ParseDecapsulationKey find in a file, and what
//     signer AsSSH is given;
//   - the cipher OpenInto and SealFrom are given, and the key length in
//     WithAESGCM: a 16- or 24-byte key is not on the list;
//   - an ML-DSA parameter set, a hash or a key-file KDF that comes from a
//     parameter, a field or a variable written more than once.
//
// A function that is passed as a value instead of called is not reported, and
// neither are calls to Go's own packages (crypto/ed25519, crypto/sha256) or TLS
// and SSH settings. No findings does not mean that a system meets the NSA's
// requirements, which cover more than the choice of algorithm.
//
// # Suppression
//
// A finding is suppressed by a directive that says why it is acceptable, for the
// deliberate egress points a secret sometimes needs:
//
//	stored = string(b) //secmem:allow the caller owns the copy and wipes it
//
//	//secmem:allow the caller owns the copy and wipes it
//	stored = string(b)
//
// It covers one line: the reported line it stands on, or, alone on a line, the
// line directly below. The reason is required. Without one the finding stays and
// says so. There is no space after the slashes; gofmt keeps the directive as it
// is, and golangci-lint does not read it.
//
// A golangci-lint directive on the reported line that names secmem-lint or all
// (//nolint:secmem-lint // reason) suppresses a finding too, but golangci-lint
// warns about secmem-lint as an unknown linter. A bare //nolint does not
// suppress, because it was usually written about another tool's finding; the
// secmem-lint finding mentions it. Neither does a list that names other linters
// only (//nolint:gosec).
//
// # Scope and limits
//
// This is a tripwire at the altitude of go vet, over a bounded set of shapes
// inside one closure body — not a proof of non-escape. It does not follow the
// slice into a function you call (keep(b) is not reported, and that call's
// result is not tainted), does not see into a closure it cannot resolve,
// treats a write through a local slice, map or pointer of unknown provenance
// as outside — whether the local is bare or held in a field or element of a
// local struct or array value; and a reference reached through a pointer,
// slice or map, a struct copied from another variable, or a field of a value
// whose address has been taken (&s, a slice of it — arr[:] is (&arr)[:] — or
// a pointer-receiver method call or method value on s, which is (&s).m) is
// never provably fresh — so an alias of outer memory is caught, at the cost of
// a possible false positive on an unusual scratch buffer, whose remedy is to
// declare the scratch as a local value or an array, or as a fresh slice held
// directly in a local or in a field of a local struct value rather than
// behind a pointer, slice or map (body := frame[4:]; copy(body, b) is reported
// for this reason, copy(frame[4:], b) is not); covers reflection and unsafe only in the
// shapes listed; and declines to guess the identity of receivers written as
// index expressions or call results, or reached through a method value bound
// to several receivers. Nor does it see a sink called through a dot import or a
// function variable, a lock taken inside a local closure that is called by name,
// or whether a wipe runs after the copy and on every path. A function given to
// sync.WaitGroup.Go or errgroup.Group.Go counts as run inside the closure, which
// is wrong when nothing in the closure waits for it. An array reset by assigning
// a zero value (d = [32]byte{}) is not seen as wiped: use clear(d[:]). Neither are
// slices wiped in a loop over a list of them. The copy that a conversion to an
// array makes (k := [32]byte(b)) is not reported, and neither is a key read from
// a file straight to the heap, as tls.LoadX509KeyPair does. It reports where a secret provably leaves the closure
// in one of those shapes, not everywhere one might.
//
// # Usage
//
//	go install github.com/deadpoets/secmem/secmem-lint/cmd/secmem-lint@latest
//	go vet -vettool=$(command -v secmem-lint) ./...
package secmemlint

package strict

import (
	"github.com/deadpoets/secmem"
	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
)

// --- N1: secret-named identifiers held in a plain string ---

var password string // want `secmem-lint: "password" is a secret-named identifier held in a plain string`

type Config struct {
	Token    string // want `secmem-lint: "Token" is a secret-named identifier held in a plain string`
	Name     string // ok: not a secret name
	Password []byte // ok: not a string
}

func n1Locals() {
	apiKey := "literal" // want `secmem-lint: "apiKey" is a secret-named identifier held in a plain string`
	username := "alice" // ok: not a secret name
	_ = apiKey
	_ = username
}

// --- L1: a constructed resource never Destroyed or handed off ---

func leaks() {
	buf, _ := secmem.NewBuffer([]byte("k")) // want `secmem-lint: buf is never Destroyed or handed off`
	_ = buf.WithBytes(func(b []byte) {})
}

func deferredOK() {
	buf, _ := secmem.NewBuffer([]byte("k"))
	defer buf.Destroy()
	_ = buf.WithBytes(func(b []byte) {})
}

// leaksViaDeclaration: the construction spelled as a var declaration is the
// same create-and-forget.
func leaksViaDeclaration() {
	var buf, _ = secmem.NewBuffer([]byte("k")) // want `secmem-lint: buf is never Destroyed or handed off`
	_ = buf.WithBytes(func(b []byte) {})
}

func declarationDeferredOK() {
	var buf, _ = secmem.NewBuffer([]byte("k"))
	defer buf.Destroy()
	_ = buf.WithBytes(func(b []byte) {})
}

func destroyedOK() {
	buf, _ := secmem.NewBuffer([]byte("k"))
	_ = buf.WithBytes(func(b []byte) {})
	_ = buf.Destroy()
}

func returnedOK() *secmem.SecureBuffer {
	buf, _ := secmem.NewBuffer([]byte("k")) // ok: ownership returned to the caller
	return buf
}

func handedOffOK() {
	buf, _ := secmem.NewBuffer([]byte("k")) // ok: ownership passed to consume
	consume(buf)
}

func consume(b *secmem.SecureBuffer) { _ = b.Destroy() }

// --- unresolvable borrowing closures ---

var sink []byte

func wrap(f func([]byte)) func([]byte) { return f }

type callbacks struct{ fn func([]byte) }

func unresolvable(buf *secmem.SecureBuffer, cb callbacks, cond bool) {
	defer buf.Destroy()
	_ = buf.WithBytes(wrap(func(b []byte) { sink = b })) // want `secmem-lint: borrowed closure is not a function literal and cannot be checked`
	_ = buf.WithBytes(cb.fn)                             // want `secmem-lint: borrowed closure is not a function literal and cannot be checked`
	fn := func(b []byte) { sink = b }
	if cond {
		fn = func(b []byte) {}
	}
	_ = buf.WithBytes(fn)                // want `secmem-lint: borrowed closure is not a function literal and cannot be checked`
	_ = buf.WithBytes(func(b []byte) {}) // ok: a literal
	_ = buf.WithBytes(nil)               // ok: not a closure
}

func overwrite(b []byte) { sink = b }

// wipeAsClosure clears the buffer and needs no look inside.
func wipeAsClosure(buf *secmem.SecureBuffer, cond bool) {
	defer buf.Destroy()
	_ = buf.WithBytes(secmem.SecureWipe) // ok
	wipe := secmem.SecureWipe
	_ = buf.WithBytes(wipe) // ok
	either := secmem.SecureWipe
	if cond {
		either = overwrite
	}
	_ = buf.WithBytes(either) // want `secmem-lint: borrowed closure is not a function literal and cannot be checked`
}

// --- a SecureArena method inside a slot borrow of an unknown arena ---

func unknownArena(slot *secmem.ArenaSlot, arena *secmem.SecureArena) {
	defer arena.Destroy()
	_ = slot.WithBytes(func(b []byte) {
		_ = arena.Destroy() // want `secmem-lint: Destroy called on a SecureArena inside a slot borrow whose arena cannot be resolved`
	})
}

// --- a borrowing method value that is only sometimes one ---

// sometimesBorrow: f is buf.WithBytes on one path and an unrelated function on
// the other, so whether the literal is borrowed is a runtime question and it
// is not checked. (Bound to borrowing accessors on EVERY path it would be —
// see the resolve fixture.)
func sometimesBorrow(buf *secmem.SecureBuffer, cond bool, plain func(func([]byte)) error) {
	defer buf.Destroy()
	f := buf.WithBytes
	if cond {
		f = plain
	}
	_ = f(func(b []byte) { sink = b }) // want `secmem-lint: closure passed through a variable that is sometimes a borrowing method value and sometimes not; it cannot be checked`
}

// --- an explicitly instantiated generic function is a resolved closure ---

// leakG is a generic borrowing function. leakG[[]byte] resolves to this
// declaration exactly as the bare name does, so the call below must not be
// reported as an unresolvable closure (the body is clean, so nothing else is
// reported either).
func leakG[T ~[]byte](b T) { _ = len(b) }

func genericInstantiatedResolved(buf *secmem.SecureBuffer) {
	defer buf.Destroy()
	_ = buf.WithBytes(leakG[[]byte]) // ok: resolved to leakG's declaration, not "cannot be checked"
}

// --- L1 across everything the libraries hand out with a Destroy ---

// leaksEveryOwnedShape: ownership is "declared in secmem or secmem-crypto and
// has a Destroy", whatever the result's shape — a pointer to a key, the
// Signer interface a parser returns, a locked workspace, a Secret value.
func leaksEveryOwnedShape(data []byte) {
	key, _ := secmemcrypto.GenerateX25519Key() // want `secmem-lint: key is never Destroyed or handed off`
	_, _ = key.PublicKey()

	signer, _ := secmemcrypto.ParsePrivateKey(data) // want `secmem-lint: signer is never Destroyed or handed off`
	_ = signer.Public()

	ws, _ := secmemcrypto.NewArgon2Workspace(64*1024, 4) // want `secmem-lint: ws is never Destroyed or handed off`
	_ = ws.Size()

	sec, _ := secmem.NewSecret(data) // want `secmem-lint: sec is never Destroyed or handed off`
	_ = sec.WithBytes(func(b []byte) {})
}

func everyOwnedShapeOK(data []byte) secmem.Secret {
	signer, _ := secmemcrypto.ParsePrivateKey(data)
	defer signer.Destroy()

	ws, _ := secmemcrypto.NewArgon2Workspace(64*1024, 4)
	defer ws.Destroy()

	sec, _ := secmem.NewSecret(data) // ok: ownership returned to the caller
	return sec
}

// slotIsNotOwned: a slot is released, not destroyed, and the arena owns its
// memory; L1 does not ask for a Destroy it does not have.
func slotIsNotOwned(arena *secmem.SecureArena) {
	slot, _ := arena.Acquire()
	_ = slot.WithBytes(func(b []byte) {})
}

// --- a borrowing wrapper's own forwarding line ---

// forwards is a borrowing wrapper: its closures are checked at its call
// sites, so the forwarding call is not reported as unresolvable.
func forwards(buf *secmem.SecureBuffer, fn func([]byte) error) error { // want forwards:`borrowWrapper\[1\]`
	return buf.WithBytesErr(fn) // ok: checked where the closure is written
}

// alsoCalls uses fn outside the borrow too, so it is not a wrapper and the
// forwarding call is still unresolvable.
func alsoCalls(buf *secmem.SecureBuffer, fn func([]byte) error) error {
	_ = fn(nil)
	return buf.WithBytesErr(fn) // want `secmem-lint: borrowed closure is not a function literal and cannot be checked`
}

// pair forwards two closures; the strict unresolvable check applies to each
// forwarded argument at the call site, not only the first.
func pair(buf *secmem.SecureBuffer, f1, f2 func([]byte)) { // want pair:`borrowWrapper\[1 2\]`
	_ = buf.WithBytes(f1)
	_ = buf.WithBytes(f2)
}

func pairCaller(buf *secmem.SecureBuffer, cb callbacks) {
	defer buf.Destroy()
	pair(buf, func(b []byte) {}, cb.fn) // want `secmem-lint: borrowed closure is not a function literal and cannot be checked`
}

// secretBufferIsNotOwned: the Secret still owns the buffer it hands out.
func secretBufferIsNotOwned(s secmem.Secret) {
	buf := s.Buffer() // ok
	_ = buf.WithBytes(func(b []byte) {})
}

// --- the directives, in the checks only strict mode has ---

func strictDirectives() {
	token := "public" //secmem:allow a page token, not a credential
	//secmem:allow handed to C code that destroys it
	kept, _ := secmem.NewBuffer([]byte("k"))
	_ = kept.WithBytes(func(b []byte) {})

	passwd := "x"                            /* want `"passwd" is a secret-named identifier .* \(the bare //nolint here does not count` */     //nolint
	lost, _ := secmem.NewBuffer([]byte("k")) /* want `lost is never Destroyed .* \(the //secmem:allow here does not count without a reason` */ //secmem:allow
	_ = lost.WithBytes(func(b []byte) {})
	_, _ = token, passwd
}

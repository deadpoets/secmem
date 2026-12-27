// Package exits covers L2 in default mode: a call that ends the process while
// a deferred Destroy is waiting.
package exits

import (
	"errors"
	"exitdep"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"testing"

	"github.com/deadpoets/secmem"
	secmemcrypto "github.com/deadpoets/secmem/secmem-crypto"
	"github.com/sirupsen/logrus"
)

func use(*secmem.SecureBuffer) error { return nil }

// --- reported ---

func osExit() {
	key, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		log.Fatal(err) // ok: there is no key on this path
	}
	defer key.Destroy()
	if err := use(key); err != nil {
		os.Exit(1) // want `secmem-lint: os.Exit ends the process without running the deferred key.Destroy\(\), so the secret is not wiped; return an error and exit after this function returns, or call secmem.WipeAllSecrets first`
	}
}

func everyExit(key *secmem.SecureBuffer, l *log.Logger, e *logrus.Entry, n int) {
	defer key.Destroy()
	switch n {
	case 0:
		log.Fatal("x") // want `log.Fatal ends the process`
	case 1:
		log.Fatalf("x") // want `log.Fatalf ends the process`
	case 2:
		log.Fatalln("x") // want `log.Fatalln ends the process`
	case 3:
		l.Fatal("x") // want `l.Fatal ends the process`
	case 4:
		syscall.Exit(1) // want `syscall.Exit ends the process`
	case 5:
		logrus.Fatal("x") // want `logrus.Fatal ends the process`
	case 6:
		e.Fatalf("x") // want `e.Fatalf ends the process`
	}
}

// secondOfTwo is the usual shape in a main: the first secret is live while
// the second one fails to load.
func secondOfTwo(pem []byte) {
	pass, err := secmem.NewBuffer([]byte("p"))
	if err != nil {
		log.Fatal(err)
	}
	defer pass.Destroy()
	signer, err := secmemcrypto.ParsePrivateKey(pem)
	if err != nil {
		log.Fatal(err) // want `without running the deferred pass.Destroy\(\), so`
	}
	defer signer.Destroy()
	log.Fatal(http.ListenAndServe(":0", nil)) // want `without running the deferred pass.Destroy\(\) and signer.Destroy\(\), so`
}

func inALiteral(key *secmem.SecureBuffer) {
	defer func() { _ = key.Destroy() }()
	os.Exit(1) // want `without running the deferred key.Destroy\(\)`
}

type app struct {
	key  *secmem.SecureBuffer
	slot *secmem.ArenaSlot
}

func (a *app) close() { _ = a.key.Destroy() }

func field(a *app) {
	defer a.key.Destroy()
	os.Exit(1) // want `without running the deferred a.key.Destroy\(\)`
}

func throughMethod(a *app) {
	defer a.close()
	os.Exit(1) // want `without running the deferred a.close\(\)`
}

func slotRelease(a *app) {
	defer a.slot.Release()
	os.Exit(1) // want `without running the deferred a.slot.Release\(\)`
}

func deferredWipeAll() {
	defer secmem.WipeAllSecrets()
	os.Exit(1) // want `without running the deferred secmem.WipeAllSecrets\(\)`
}

// onSomePaths: the deferred call is waiting on one of the ways here.
func onSomePaths(cond bool) {
	if cond {
		key, err := secmem.NewBuffer([]byte("k"))
		if err != nil {
			log.Fatal(err)
		}
		defer key.Destroy()
	}
	os.Exit(1) // want `without running the deferred key.Destroy\(\)`
}

func wipedOnOnePathOnly(key *secmem.SecureBuffer, cond bool) {
	defer key.Destroy()
	if cond {
		_ = secmem.WipeAllSecrets()
	}
	os.Exit(1) // want `without running the deferred key.Destroy\(\)`
}

func insideBorrow(key *secmem.SecureBuffer) {
	defer key.Destroy()
	_ = key.WithBytes(func(b []byte) {
		if len(b) == 0 {
			log.Fatal("empty") // want `return an error from the closure and exit after the function returns \(secmem.WipeAllSecrets would deadlock inside the borrow\)`
		}
	})
}

// inScope: Scope destroys the buffer with a deferred call of its own.
func inScope() error {
	return secmem.Scope(32, func(b *secmem.SecureBuffer) error {
		if err := use(b); err != nil {
			log.Fatal(err) // want `without running the deferred b.Destroy\(\)`
		}
		return nil
	})
}

// deferredTooLate: deferred calls run last in, first out, so this one exits
// before the Destroy deferred above it.
func deferredTooLate(key *secmem.SecureBuffer) {
	defer key.Destroy()
	defer func() {
		os.Exit(1) // want `without running the deferred key.Destroy\(\)`
	}()
}

// ownDefer: a literal's own deferred Destroy counts wherever the literal runs.
func ownDefer() {
	http.HandleFunc("/", func(http.ResponseWriter, *http.Request) {
		key, err := secmem.NewBuffer([]byte("k"))
		if err != nil {
			return
		}
		defer key.Destroy()
		log.Fatal("x") // want `without running the deferred key.Destroy\(\)`
	})
}

var command = struct{ run func() }{
	run: func() {
		key, _ := secmem.NewBuffer([]byte("k"))
		defer key.Destroy()
		os.Exit(1) // want `without running the deferred key.Destroy\(\)`
	},
}

// --- helpers ---

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func cleanExit() {
	_ = secmem.WipeAllSecrets()
	os.Exit(1)
}

// serve only calls something that can exit: too far away to be sure of.
func serve(err error) { check(err) }

func helpers(key *secmem.SecureBuffer, err error, n int) {
	defer key.Destroy()
	die := func() { os.Exit(2) }
	switch n {
	case 0:
		fatal(err) // want `fatal ends the process without running the deferred key.Destroy\(\)`
	case 1:
		check(err) // want `check can end the process without running the deferred key.Destroy\(\)`
	case 2:
		die() // want `die ends the process`
	case 3:
		exitdep.Fatal(err) // want `exitdep.Fatal ends the process`
	case 4:
		exitdep.Wrapped(err) // want `exitdep.Wrapped ends the process`
	case 5:
		cleanExit() // ok: it wipes first
	case 6:
		exitdep.WipeAndFatal(err) // ok: it wipes first
	case 7:
		exitdep.Check(err) // ok: another package's function that only sometimes exits
	case 8:
		serve(err) // ok: not followed further
	}
}

// --- not reported ---

func wipedFirst(key *secmem.SecureBuffer) {
	defer key.Destroy()
	_ = secmem.WipeAllSecrets()
	os.Exit(1) // ok
}

func destroyedFirst(key *secmem.SecureBuffer) {
	defer key.Destroy()
	_ = key.Destroy()
	os.Exit(0) // ok
}

func destroyedByHelper(a *app, key *secmem.SecureBuffer, n int) {
	defer a.close()
	defer key.Destroy()
	wipe := func() { _ = key.Destroy() }
	wipe()
	a.close()
	os.Exit(n) // ok
}

func destroyArg(b *secmem.SecureBuffer) { _ = b.Destroy() }

func destroyedThroughArgument(key *secmem.SecureBuffer) {
	defer key.Destroy()
	destroyArg(key)
	os.Exit(1) // ok
}

func shutdown() { _ = secmem.WipeAllSecrets() }

func wipedByHelper(key *secmem.SecureBuffer) {
	defer key.Destroy()
	shutdown()
	os.Exit(1) // ok
}

// exitDeferredFirst is the way to return a status: the exit was deferred
// first, so it runs last, after the Destroy.
func exitDeferredFirst() {
	code := 0
	defer func() { os.Exit(code) }() // ok
	key, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		code = 1
		return
	}
	defer key.Destroy()
	code = 2
}

func deferredBeforeTheCheck() {
	key, err := secmem.NewBuffer([]byte("k"))
	defer key.Destroy()
	if err != nil {
		log.Fatal(err) // ok: no key was made
	}
	_ = use(key)
}

func nilOnThisPath(key *secmem.SecureBuffer) {
	defer key.Destroy()
	if key == nil {
		os.Exit(1) // ok
	}
	_ = use(key)
}

func panics(key *secmem.SecureBuffer) {
	defer key.Destroy()
	panic("x") // ok: deferred calls run
}

func inATest(t *testing.T, key *secmem.SecureBuffer) {
	defer key.Destroy()
	if key.Len() == 0 {
		t.Fatal("empty") // ok: deferred calls run
	}
}

func logsOnly(key *secmem.SecureBuffer) {
	defer key.Destroy()
	log.Print("x")
	logrus.Info("x")
}

// noDefer has no Destroy the exit skips; strict mode reports it.
func noDefer() {
	key, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		log.Fatal(err)
	}
	if err := key.WithBytes(func([]byte) {}); err != nil {
		log.Fatal(err) // ok in default mode
	}
	_ = key.Destroy()
}

// fromAGoroutine: whether the Destroy is still waiting when the signal comes
// is a question of time; strict mode reports it.
func fromAGoroutine(key *secmem.SecureBuffer) {
	defer key.Destroy()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	go func() {
		<-sig
		os.Exit(1) // ok in default mode
	}()
	_ = use(key)
}

// run and entry are the shape the message asks for.
func run() error {
	key, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		return err
	}
	defer key.Destroy()
	return errors.Join(use(key))
}

func entry() {
	if err := run(); err != nil {
		log.Fatal(err) // ok: run has returned
	}
}

func suppressed(key *secmem.SecureBuffer) {
	defer key.Destroy()
	os.Exit(1) //nolint:secmem-lint // the machine powers off next
}

type other struct{}

func (other) Destroy() error { return nil }

func notASecret(o other) {
	defer o.Destroy()
	os.Exit(1) // ok: not a secmem type
}

// throughSecretBuffer: destroying a Secret's buffer destroys the Secret.
func throughSecretBuffer(s secmem.Secret, n int) {
	defer s.Destroy()
	if n == 0 {
		os.Exit(1) // want `without running the deferred s.Destroy\(\)`
	}
	_ = s.Buffer().Destroy()
	os.Exit(1) // ok
}

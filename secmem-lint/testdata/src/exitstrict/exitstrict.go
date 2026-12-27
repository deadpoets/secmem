// Package exitstrict covers what L2 adds under -strict: a live secret with no
// deferred Destroy, and an exit in a literal that runs at an unknown time.
package exitstrict

import (
	"log"
	"os"

	"github.com/deadpoets/secmem"
)

func plain(*secmem.SecureBuffer) error { return nil }

func noDefer() {
	key, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		log.Fatal(err) // ok: there is no key
	}
	if err := key.WithBytes(func([]byte) {}); err != nil {
		log.Fatal(err) // want `secmem-lint: log.Fatal ends the process before key.Destroy\(\), so the secret is not wiped`
	}
	_ = key.Destroy()
	os.Exit(0) // ok: destroyed
}

func twoLive() {
	a, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		log.Fatal(err)
	}
	b, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		log.Fatal(err) // want `ends the process before a.Destroy\(\), so`
	}
	if a.Len() != b.Len() {
		os.Exit(1) // want `ends the process before a.Destroy\(\) and b.Destroy\(\), so`
	}
	_ = a.Destroy()
	_ = b.Destroy()
}

// handedOff: someone else may own key now.
func handedOff() {
	key, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		return
	}
	if plain(key) != nil {
		os.Exit(1) // ok
	}
}

func goroutine(key *secmem.SecureBuffer, done chan bool) {
	defer key.Destroy()
	go func() {
		<-done
		os.Exit(1) // want `without running the deferred key.Destroy\(\) if it runs before the function around it returns, so the secret is not wiped; let that function return and exit after it, or call secmem.WipeAllSecrets first`
	}()
	go func() {
		<-done
		_ = secmem.WipeAllSecrets()
		os.Exit(1) // ok
	}()
	<-done
}

func beforeTheDefer(done chan bool) {
	go func() {
		<-done
		os.Exit(1) // ok: nothing is waiting where the goroutine starts
	}()
	key, err := secmem.NewBuffer([]byte("k"))
	if err != nil {
		return
	}
	defer key.Destroy()
}

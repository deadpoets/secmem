// Package exitdep holds exit helpers another package calls.
package exitdep

import (
	"log"
	"os"

	"github.com/deadpoets/secmem"
)

func Fatal(err error) { // want Fatal:"endsProcess"
	log.Print(err)
	os.Exit(1)
}

// Wrapped always ends the process through another helper.
func Wrapped(err error) { // want Wrapped:"endsProcess"
	Fatal(err)
}

// WipeAndFatal wipes first, so it is safe to call with a secret live.
func WipeAndFatal(err error) {
	_ = secmem.WipeAllSecrets()
	log.Fatal(err)
}

// Check exits only sometimes. A caller in another package may be unable to
// change it, so it is not reported there.
func Check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

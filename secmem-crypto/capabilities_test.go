package secmemcrypto

import (
	"reflect"
	"testing"
	"time"

	"github.com/deadpoets/secmem"
)

// capableKey is a key as the tests of Capabilities see it.
type capableKey interface {
	sealableKey
	Capabilities() secmem.Capabilities
}

var (
	_ capableKey = Signer(nil)
	_ capableKey = DecapsulationKey(nil)
	_ capableKey = (*X25519Key)(nil)
)

// TestKeyCapabilities: every key type reports what its buffer does, through its
// whole life, and a nil or zero-value key what a nil buffer does.
func TestKeyCapabilities(t *testing.T) {
	noKey := (*secmem.SecureBuffer)(nil).Capabilities()
	for _, c := range keySealCases {
		t.Run(c.name, func(t *testing.T) {
			sealable, buf := c.newKey(t)
			k := sealable.(capableKey)
			// Every buffer here is allocated in the same way, so the key's
			// report is the first buffer's also where there are two, unless one
			// of them missed memfd_secret.
			want := buf.Capabilities()
			if c.others != nil {
				for _, b := range c.others(k) {
					want = weakerCapabilities(want, b.Capabilities())
				}
			}
			if !want.OffHeap && !want.Insecure {
				t.Fatalf("control: the key's buffer reports %v", want)
			}
			check := func(state string) {
				t.Helper()
				if got := k.Capabilities(); got != want {
					t.Errorf("%s: %+v, want %+v", state, got, want)
				}
			}
			check("open")
			sealSteps(t, k.Seal)
			check("sealed")
			sealSteps(t, k.Unseal, k.Destroy)
			check("destroyed")

			if got := c.null.(capableKey).Capabilities(); got != noKey {
				t.Errorf("nil key: %+v, want %+v", got, noKey)
			}
			zero := reflect.New(reflect.TypeOf(c.null).Elem()).Interface().(capableKey)
			if got := zero.Capabilities(); got != noKey {
				t.Errorf("zero-value key: %+v, want %+v", got, noKey)
			}
		})
	}
}

// TestKeyCapabilities_DuringAnOperation asks from inside a borrow of the key
// with a Seal queued behind it, where a second read lock would never be granted.
func TestKeyCapabilities_DuringAnOperation(t *testing.T) {
	for _, c := range keySealCases {
		t.Run(c.name, func(t *testing.T) {
			k, buf := c.newKey(t)
			sealed := make(chan error, 1)
			inTime := func(f func()) bool {
				done := make(chan struct{})
				go func() { f(); close(done) }()
				select {
				case <-done:
					return true
				case <-time.After(200 * time.Millisecond):
					return false
				}
			}
			var answered, queued bool
			if err := buf.WithBytesErr(func([]byte) error {
				go func() { sealed <- k.Seal() }()
				for deadline := time.Now().Add(10 * time.Second); !queued && time.Now().Before(deadline); {
					// A reader that is not let in shows that the Seal is waiting.
					queued = !inTime(func() { _ = buf.WithBytesErr(borrowNothing) }) //secmem:allow from another goroutine, and meant to wait
				}
				done := make(chan struct{})
				go func() { k.(capableKey).Capabilities(); close(done) }()
				select {
				case <-done:
					answered = true
				case <-time.After(10 * time.Second):
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := <-sealed; err != nil {
				skipIfLockRefused(t, err)
				t.Fatal(err)
			}
			if !queued {
				t.Fatal("control: no Seal was waiting")
			}
			if !answered {
				t.Fatal("Capabilities waited for the operation in progress")
			}
		})
	}
}

// TestWeakerCapabilities_EveryField knows which value of every field is the
// weaker one. A field it does not know must be added here, and to
// weakerCapabilities if true is its weaker value. The core releases this module
// builds against do not all have the same fields.
func TestWeakerCapabilities_EveryField(t *testing.T) {
	weakerWhenTrue := map[string]bool{
		"OffHeap": false, "Mlocked": false, "MemfdSecret": false, "NoDump": false, "NoFork": false,
		"FlushedWipe": false, "RegisterScrub": false, "RuntimeSecret": false, "FrameScrub": false,
		"AsyncPreemptSuppressed": false, "VectorRegisterClear": false, "GPRegisterClear": false,
		"GuardPages": false, "ClosedAtRest": false, "DestroyQuarantine": false,
		"Insecure": true, "UnauthenticatedSeal": true,
	}
	typ := reflect.TypeFor[secmem.Capabilities]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		if field.Type.Kind() != reflect.Bool {
			if n := field.Name; n != "GOOS" && n != "GOARCH" && n != "ProbeErr" {
				t.Errorf("%s: which of two values is the weaker one?", n)
			}
			continue
		}
		weaker, known := weakerWhenTrue[field.Name]
		if !known {
			t.Errorf("%s: is true or false the weaker value?", field.Name)
			continue
		}
		with := func(v bool) secmem.Capabilities {
			c := secmem.Capabilities{GOOS: "os", GOARCH: "arch"}
			reflect.ValueOf(&c).Elem().Field(i).SetBool(v)
			return c
		}
		for _, a := range []bool{false, true} {
			for _, b := range []bool{false, true} {
				want := a && b
				if weaker {
					want = a || b
				}
				if got := weakerCapabilities(with(a), with(b)); got != with(want) {
					t.Errorf("%s: %v and %v give %+v", field.Name, a, b, got)
				}
			}
		}
	}
}

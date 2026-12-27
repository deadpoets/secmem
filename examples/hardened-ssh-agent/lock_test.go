//go:build unix

package main

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"

	"github.com/deadpoets/secmem"
)

// TestLock_KeepsADerivationNotThePassphrase: after Lock, what the keyring
// holds is Argon2id of the passphrase and the salt, computed here again with
// golang.org/x/crypto, and the passphrase itself is in none of its fields.
//
// The passphrase is as long as the derivation, so that a keyring that stored
// it in the derivation's place would pass every other check of the lock.
func TestLock_KeepsADerivationNotThePassphrase(t *testing.T) {
	passphrase := []byte("a passphrase of exactly 32 bytes")
	if len(passphrase) != lockCheckLen {
		t.Fatalf("the test's passphrase is %d bytes, want %d", len(passphrase), lockCheckLen)
	}
	k := NewKeyring(false)
	defer k.DestroyAll()
	if err := k.Lock(passphrase); err != nil {
		t.Fatalf("Lock: %v", err)
	}

	// RFC 9106's second recommended parameter set.
	want := argon2.IDKey(passphrase, k.lockSalt[:], 3, 64*1024, 4, lockCheckLen)
	if eq, err := k.lockCheck.ConstantTimeEqual(want); err != nil || !eq {
		t.Errorf("the lock state is not Argon2id(passphrase, salt): equal=%v, err=%v", eq, err)
	}
	if where := findBytes(reflect.ValueOf(k), passphrase, "Keyring"); where != "" {
		t.Errorf("the passphrase is in %s", where)
	}

	// The search has to be able to find it, in each kind of place it looks.
	planted, err := secmem.NewBuffer(bytes.Clone(passphrase))
	if err != nil {
		t.Skipf("NewBuffer: %v", err)
	}
	defer planted.Destroy()
	for _, v := range []any{
		&struct{ p []byte }{passphrase},
		&struct{ p string }{"x" + string(passphrase)},
		&struct{ p [32]byte }{[32]byte(passphrase)},
		&struct{ p []*record }{[]*record{{comment: string(passphrase)}}},
		&struct{ p *secmem.SecureBuffer }{planted},
	} {
		if findBytes(reflect.ValueOf(v), passphrase, "planted") == "" {
			t.Errorf("control failed: the search misses the passphrase in a %T", v)
		}
	}
}

// findBytes returns the path of the first value reachable from v that contains
// want, or "". It reads the contents of SecureBuffers and does not look
// inside interfaces.
func findBytes(v reflect.Value, want []byte, path string) string {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return ""
		}
		if v.Type() == reflect.TypeFor[*secmem.SecureBuffer]() {
			found := ""
			err := (*secmem.SecureBuffer)(v.UnsafePointer()).WithBytesErr(func(b []byte) error {
				if bytes.Contains(b, want) {
					found = path
				}
				return nil
			})
			if err != nil {
				return fmt.Sprintf("%s, perhaps: it cannot be read: %v", path, err)
			}
			return found
		}
		return findBytes(v.Elem(), want, path)
	case reflect.String:
		if strings.Contains(v.String(), string(want)) {
			return path
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if p := findBytes(v.Field(i), want, path+"."+v.Type().Field(i).Name); p != "" {
				return p
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			b := make([]byte, v.Len())
			for i := range b {
				b[i] = byte(v.Index(i).Uint())
			}
			if bytes.Contains(b, want) {
				return path
			}
			return ""
		}
		for i := range v.Len() {
			if p := findBytes(v.Index(i), want, fmt.Sprintf("%s[%d]", path, i)); p != "" {
				return p
			}
		}
	}
	return ""
}

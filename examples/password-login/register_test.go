package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRegister_RefusesAnExistingUser: registering a name that is already
// taken must fail and leave the account as it was. If it replaced the
// record, anyone who could reach registration could set a new password on
// someone else's account and log in as them.
func TestRegister_RefusesAnExistingUser(t *testing.T) {
	t.Chdir(t.TempDir())

	if err := register("alice", pw(t, "alice's own password")); err != nil {
		t.Fatalf("register: %v", err)
	}
	err := register("alice", pw(t, "someone else's password"))
	if !errors.Is(err, errUserExists) {
		t.Errorf("second register of the same name = %v, want errUserExists", err)
	}
	if err := login("alice", pw(t, "alice's own password")); err != nil {
		t.Errorf("the original password no longer logs in: %v", err)
	}
	if err := login("alice", pw(t, "someone else's password")); !errors.Is(err, errLoginFailed) {
		t.Errorf("login with the second registration's password = %v, want errLoginFailed", err)
	}
}

// TestRun_EmptyPasswordIsNotRegistered: pressing Enter by mistake must not make
// an account that anyone can open.
func TestRun_EmptyPasswordIsNotRegistered(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := run("register", "alice", strings.NewReader("\n")); !errors.Is(err, errEmptyPassword) {
		t.Errorf("register with an empty password = %v, want errEmptyPassword", err)
	}
	if _, err := os.Stat(dbPath("alice")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a record was written (stat: %v)", err)
	}
}

// TestRun_RefusesNamesThatAreNotFileNames: the name becomes part of a file name,
// and on Windows a colon in it names a stream of another file.
func TestRun_RefusesNamesThatAreNotFileNames(t *testing.T) {
	for _, user := range []string{"", ".", "..", "a/b", `a\b`, "a:b"} {
		t.Chdir(t.TempDir())
		if err := run("register", user, strings.NewReader("a password\n")); err == nil {
			t.Errorf("user name %q was accepted", user)
		}
		if left, _ := os.ReadDir("."); len(left) != 0 {
			t.Errorf("user name %q left %v", user, left)
		}
	}
}

// TestWriteRecord_RemovesAnIncompleteRecord: a record that could not be written
// would block its name for good.
func TestWriteRecord_RemovesAnIncompleteRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path) // read-only, so that the write fails
	if err != nil {
		t.Fatal(err)
	}
	if err := writeRecord(f, "salt:derivation\n"); err == nil {
		t.Fatal("writing to a read-only file succeeded")
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the incomplete record is still there (stat: %v)", err)
	}
}

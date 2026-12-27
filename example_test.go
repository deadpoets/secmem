package secmem_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/deadpoets/secmem"
)

// The package-level example shows the core lifecycle: create, defer Destroy
// immediately, and touch the plaintext only inside a borrowing closure.
func Example() {
	key := []byte("super-secret-signing-key")

	buf, err := secmem.NewBuffer(key) // key is wiped after the copy
	if err != nil {
		// On a platform with no lockable off-heap memory this is
		// ErrNoSecureMemory unless WithInsecureFallback() is passed.
		fmt.Println("alloc:", err)
		return
	}
	defer func() { _ = buf.Destroy() }()

	err = buf.WithBytesErr(func(borrowed []byte) error {
		// borrowed is valid ONLY here — never store it or send it elsewhere.
		fmt.Println("secret length:", len(borrowed))
		return nil
	})
	if err != nil {
		fmt.Println("access:", err)
	}
	// Output: secret length: 24
}

// Scope binds a buffer's lifetime to a function and wipes it on return, even
// on panic.
func ExampleScope() {
	err := secmem.Scope(32, func(buf *secmem.SecureBuffer) error {
		if _, err := buf.CopyIn([]byte("derived-key-material"), 0); err != nil {
			return err
		}
		return buf.WithBytesErr(func(b []byte) error {
			// len(b), not buf.Len(): the borrowed slice already carries the
			// length and needs no lock, whereas Len takes the read lock a
			// second time from inside the borrow. That is not reentrant — the
			// lock is writer-preferring, so the nested acquire waits behind any
			// queued writer and deadlocks the moment a Destroy or an emergency
			// wipe arrives between the two.
			fmt.Println("filled", len(b), "bytes")
			return nil
		})
	})
	if err != nil {
		fmt.Println("scope:", err)
	}
	// Output: filled 32 bytes
}

// Secret is safe to embed in structs that get logged, formatted, or
// marshalled: every such path yields the redaction sentinel, never the
// contents.
func ExampleSecret() {
	token, err := secmem.NewSecret([]byte("ghp_realtokenvalue"))
	if err != nil {
		fmt.Println("secret:", err)
		return
	}
	defer func() { _ = token.Destroy() }()

	type Config struct {
		User  string
		Token secmem.Secret
	}
	cfg := Config{User: "svc-account", Token: token}

	// Formatting the whole struct cannot leak the token.
	fmt.Printf("%v\n", cfg)
	// Output: {svc-account [REDACTED]}
}

// tokenField is a field of a decoded document that takes its value into secure
// memory. It prints and marshals as "[REDACTED]", because Secret does.
type tokenField struct{ secmem.Secret }

// UnmarshalJSON gets the token as it stands in the document, quotes included.
// That is a part of the document's own memory, so NewSecret, which wipes what
// it is given, removes the token from the document as well.
func (f *tokenField) UnmarshalJSON(raw []byte) error {
	if len(raw) < 2 || raw[0] != '"' || bytes.IndexByte(raw, '\\') >= 0 {
		return errors.New("the token must be a JSON string without escapes")
	}
	_ = f.Destroy() // the key may occur twice; the last one counts
	var err error
	f.Secret, err = secmem.NewSecret(raw[1 : len(raw)-1])
	return err
}

// A token in a JSON document: the document is read into a buffer and decoded
// there with json.Unmarshal. A json.Decoder would copy the document into
// memory of its own, which nothing can wipe.
func ExampleNewSecret_json() {
	source := strings.NewReader(`{"user":"svc-account","token":"ghp_realtokenvalue"}`)

	const maxDoc = 64 << 10
	doc, err := secmem.NewBufferFromReader(source, maxDoc+1)
	if err != nil {
		fmt.Println("read:", err)
		return
	}
	defer func() { _ = doc.Destroy() }()
	if doc.Len() > maxDoc {
		fmt.Println("the document is too large")
		return
	}

	var cfg struct {
		User  string     `json:"user"`
		Token tokenField `json:"token"`
	}
	err = doc.WithBytesErr(func(b []byte) error {
		if err := json.Unmarshal(b, &cfg); err != nil { //nolint:secmem-lint // tokenField moves the token into secure memory
			return err
		}
		fmt.Println("token still in the document:", bytes.Contains(b, []byte("ghp_")))
		return nil
	})
	defer func() { _ = cfg.Token.Destroy() }()
	if err != nil {
		fmt.Println("decode:", err)
		return
	}
	fmt.Printf("%+v\n", cfg)
	fmt.Println("token length:", cfg.Token.Buffer().Len())
	// Output:
	// token still in the document: false
	// {User:svc-account Token:[REDACTED]}
	// token length: 18
}

// Probe reports what the running platform can do; use it once at startup to
// log or gate on the protections in force. The output varies by platform, so
// this example only demonstrates the call.
func ExampleProbe() {
	caps := secmem.Probe()
	if caps.Insecure {
		// Refuse to start, or accept the risk deliberately.
		fmt.Println("no secure memory on this platform")
	}
	for _, w := range caps.Warnings() {
		_ = w // e.g. slog.Warn("secmem", "degradation", w)
	}
}

// SecureArena pools many small same-size secrets in one locked slab — O(1)
// OS overhead where one buffer per secret would exhaust RLIMIT_MEMLOCK.
func ExampleSecureArena() {
	arena, err := secmem.NewArena(32, 128) // 128 slots of 32 bytes
	if err != nil {
		fmt.Println("arena:", err)
		return
	}
	defer func() { _ = arena.Destroy() }()

	slot, err := arena.Acquire()
	if err != nil {
		fmt.Println("acquire:", err)
		return
	}
	_ = slot.WithBytes(func(b []byte) {
		copy(b, []byte("per-session-key"))
	})
	fmt.Println("live slots:", arena.LiveCount())

	_ = slot.Release() // wiped and returned to the pool
	fmt.Println("live slots:", arena.LiveCount())
	// Output:
	// live slots: 1
	// live slots: 0
}

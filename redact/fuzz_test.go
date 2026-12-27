package redact_test

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/deadpoets/secmem/redact"
)

// FuzzSanitize checks three invariants on arbitrary input: Sanitize does not
// panic, its output is idempotent (a second pass is a no-op), and no C0 control
// byte or DEL survives — the CWE-117 backstop that must hold even when every
// content rule misses. C1 is not checked here; TestSanitize_C1AndInvalidUTF8
// covers it with fixed inputs.
func FuzzSanitize(f *testing.F) {
	for _, seed := range []string{
		"",
		"password=hunter2",
		"clean text with no secrets",
		"line1\r\nline2\x00\x07",
		"ghp_" + strings.Repeat("a", 36),
		strings.Repeat("A", 9000),
		// A hex run past maxLen, broken by a non-hex word char: truncation
		// creates a word boundary the input did not have.
		strings.Repeat("a", 6000) + "r" + strings.Repeat("a", 6000),
		"\x1b[31mred\x1b[0m",
		"\u009b31mred", // the one-character C1 form of the same escape
		"cut \xc2",     // not UTF-8: half of a C1 character
	} {
		f.Add(seed)
	}

	// The strict sanitizer (all rules, no allowlist) is the most aggressive
	// configuration and the right one to fuzz.
	s := redact.NewStrictSanitizer()

	f.Fuzz(func(t *testing.T, in string) {
		out := s.Sanitize(in)

		// Idempotent: re-sanitizing must not change anything.
		if again := s.Sanitize(out); again != out {
			t.Fatalf("not idempotent:\n in:   %q\n out:  %q\n twice:%q", in, out, again)
		}

		// No control characters may survive (they are the injection vector).
		// The same byte can be one in Latin-1, so the output must be UTF-8.
		if !utf8.ValidString(out) {
			t.Fatalf("invalid UTF-8 survived sanitization of %q -> %q", in, out)
		}
		for _, r := range out {
			if unicode.IsControl(r) { // C0, DEL and C1
				t.Fatalf("control char %#x survived sanitization of %q -> %q", r, in, out)
			}
		}
	})
}

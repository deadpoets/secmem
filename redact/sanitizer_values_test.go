package redact_test

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/deadpoets/secmem/redact"
)

// TestSanitize_WholeValue: the forms of a value of which a rule could take the
// first part and leave the rest. Every case names all the text that must be gone.
func TestSanitize_WholeValue(t *testing.T) {
	t.Parallel()
	s := redact.NewDefaultSanitizer()
	header := func(kv ...string) string {
		h := http.Header{"Accept": {"*/*"}}
		for i := 0; i < len(kv); i += 2 {
			h.Add(kv[i], kv[i+1])
		}
		return fmt.Sprintf("%v", h)
	}
	for _, c := range []struct {
		name, in string
		gone     []string
	}{
		// Lists.
		{"two cookies in a printed header", header("Set-Cookie", "sid=FIRST; Path=/", "Set-Cookie", "csrf=SECOND; Path=/; Secure"), []string{"FIRST", "SECOND"}},
		{"two cookies in a JSON header", `{"Set-Cookie":["sid=FIRST; Path=/", "csrf=SECOND; Secure"]}`, []string{"FIRST", "SECOND"}},
		{"two API keys in a printed header", header("X-Api-Key", "FIRST", "X-Api-Key", "SECOND"), []string{"FIRST", "SECOND"}},
		{"JSON array", `{"password": ["FIRST", "SECOND"]}`, []string{"FIRST", "SECOND"}},
		{"text after the list", "password=[FIRST]SECOND", []string{"FIRST", "SECOND"}},
		{"list cut off", `{"password": ["FIRST", "SEC`, []string{"FIRST", "SEC"}},

		// Quotes that never close, as truncation leaves them.
		{"double", `{"password":"correct horse batt`, []string{"correct", "horse", "batt"}},
		{"double, cut in an escape", `{"password":"correct horse\`, []string{"correct", "horse"}},
		{"single", `{'password': 'correct horse batt`, []string{"correct", "horse", "batt"}},
		{"JSON-escaped", `{\"password\":\"correct horse batt`, []string{"correct", "horse", "batt"}},
		{"JSON-escaped, cut in the closer", `{\"password\":\"correct horse\`, []string{"correct", "horse"}},
		{"Authorization", `{"Authorization":"Bearer tok horse`, []string{"tok", "horse"}},
		{"Authorization list", `map[Authorization:[Bearer tok horse`, []string{"tok", "horse"}},
		{"Cookie", `{"Cookie":"a=FIRST; b=c SECOND`, []string{"FIRST", "SECOND"}},
	} {
		got := s.Sanitize(c.in)
		for _, g := range c.gone {
			if strings.Contains(got, g) {
				t.Errorf("%s: %q is left:\n in:  %q\n out: %q", c.name, g, c.in, got)
			}
		}
		if again := s.Sanitize(got); again != got {
			t.Errorf("%s: not idempotent:\n once:  %q\n twice: %q", c.name, got, again)
		}
	}
}

// TestSanitize_WholeValueSparesTheRest is the other direction: what stands next
// to a list or a quoted value, and text that only looks like one.
func TestSanitize_WholeValueSparesTheRest(t *testing.T) {
	t.Parallel()
	s := redact.NewDefaultSanitizer()
	for _, in := range []string{
		"list [a b] and it's quoted 'like this'",
		"oauth2: cannot fetch token",
	} {
		if got := s.Sanitize(in); got != in {
			t.Errorf("altered:\n in:  %q\n out: %q", in, got)
		}
	}
	for _, c := range []struct{ in, kept string }{
		{"map[Set-Cookie:[a=1 b=2] User-Agent:[curl/8]]", "User-Agent:[curl/8]"},
		{"{Token:[a b] User:bob}", "User:bob"},
		{`{"token": ["a", "b"], "user": "bob"}`, `"user": "bob"`},
		{`{"token":"abc","user":"bob"}`, `"user":"bob"`},
		{"Authorization: Basic dXNlcg=\nHost: example.com", "Host: example.com"},
	} {
		if got := s.Sanitize(c.in); !strings.Contains(got, c.kept) {
			t.Errorf("Sanitize(%q) = %q, want %q kept", c.in, got, c.kept)
		}
	}
}

// TestSanitize_CutValueKeepsTheMarker: a quoted value that the length limit cuts
// is gone, and the text still says that it was cut.
func TestSanitize_CutValueKeepsTheMarker(t *testing.T) {
	t.Parallel()
	in := strings.Repeat("word ", 812) + `"password":"correct horse battery staple"`
	got := redact.NewDefaultSanitizer().Sanitize(in)
	if strings.Contains(got, "horse") || strings.Contains(got, "correct") {
		t.Errorf("part of the value is left: %q", got[len(got)-80:])
	}
	if !strings.HasSuffix(got, "[REDACTED:password_field][REDACTED:truncated]") {
		t.Errorf("want the password tag and the truncation marker at the end: %q", got[len(got)-80:])
	}
}

// TestSanitize_LinearOnOpenValues repeats a key with a value that never closes.
// A rule that looked for the end of each one and failed would read the rest of
// the text once per key.
func TestSanitize_LinearOnOpenValues(t *testing.T) {
	t.Parallel()
	if raceEnabled {
		return // many times slower, and the detector has nothing to add
	}
	s := redact.NewSanitizer(redact.DefaultRules(), redact.WithAllowlist(redact.DefaultAllowlist()), redact.WithMaxLen(0))
	for _, unit := range []string{
		"password=[a ", "Authorization: [a ", "Cookie: [a ",
		`password=["a\" `, `password="a\" `, `password=\"a `, `password=\"a" `, "password='a ",
	} {
		timeSmall := timeSanitize(s, strings.Repeat(unit, 2<<10/len(unit)))
		timeLarge := timeSanitize(s, strings.Repeat(unit, 20<<10/len(unit)))
		// Linear is 10, quadratic 100. Below 20 ms the clock is too coarse.
		if timeLarge > 40*timeSmall && timeLarge > 20*time.Millisecond {
			t.Errorf("%q repeated: 2 KB took %v, 20 KB %v", unit, timeSmall, timeLarge)
		}
	}
}

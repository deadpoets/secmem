package redact_test

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/deadpoets/secmem/redact"
)

// logBoth logs attr through a default Handler to a text and a JSON sink and
// returns what each wrote.
func logBoth(attr slog.Attr, opts ...redact.HandlerOption) map[string]string {
	text, js, tbuf, jbuf := sinks(opts...)
	text.Info("m", attr)
	js.Info("m", attr)
	return map[string]string{"text": tbuf.String(), "json": jbuf.String()}
}

// TestHandler_PluralAndJoinedKeys: the plural names and the ones written in one
// word are sensitive keys, for an attribute and for a struct field.
func TestHandler_PluralAndJoinedKeys(t *testing.T) {
	t.Parallel()
	for _, key := range []string{
		"passwords", "userPasswords", "tokens", "access_tokens", "secrets", "api_keys", "privateKeys", "signing_keys",
		"dbpassword", "accesstoken", "refreshtoken", "authtoken", "sessionid", "clientsecret",
		"encryption_key", "encryptionKeys",
	} {
		for sink, out := range logBoth(slog.Any(key, []string{"plainval"})) {
			if strings.Contains(out, "plainval") || !strings.Contains(out, "[REDACTED:key]") {
				t.Errorf("%s: %s is not redacted by key: %s", sink, key, out)
			}
		}
	}
	for sink, out := range logBoth(slog.Any("v", struct {
		Tokens     []string
		Dbpassword string
	}{[]string{"plainval"}, "plainval"})) {
		if strings.Contains(out, "plainval") {
			t.Errorf("%s: a struct field is not redacted by name: %s", sink, out)
		}
	}
}

// TestHandler_CountsUnderPluralKeysStay: a number or a bool under a plural name
// is not a secret, wherever it is; under a key the caller added it is.
func TestHandler_CountsUnderPluralKeysStay(t *testing.T) {
	t.Parallel()
	type usage struct {
		PromptTokens int
		Limit        map[string]any
	}
	n := 4242
	for _, attr := range []slog.Attr{
		slog.Int("tokens", n),
		slog.Float64("max_tokens", 4242),
		slog.Any("tokens", &n),
		slog.Any("usage", usage{PromptTokens: n}),
		slog.Any("usage", usage{Limit: map[string]any{"tokens": n}}),
		slog.Group("usage", "total_tokens", n),
	} {
		for sink, out := range logBoth(attr) {
			if !strings.Contains(out, "4242") {
				t.Errorf("%s: the count in %v is gone: %s", sink, attr, out)
			}
		}
	}
	for _, c := range []struct {
		attr slog.Attr
		opts []redact.HandlerOption
	}{
		{slog.Int("tokens", 4242), []redact.HandlerOption{redact.WithSensitiveKeys("tokens")}},
		{slog.Int("token", 4242), nil},
		{slog.Any("tokens", []int{4242}), nil},
		{slog.String("tokens", "4242"), nil},
	} {
		// The value, not a bare 4242, which the time can contain.
		for sink, out := range logBoth(c.attr, c.opts...) {
			if !strings.Contains(out, "[REDACTED:key]") {
				t.Errorf("%s: %v is not redacted: %s", sink, c.attr, out)
			}
		}
	}
}

// TestHandler_OrdinaryKeysStay: names near the ones added are left alone.
func TestHandler_OrdinaryKeysStay(t *testing.T) {
	t.Parallel()
	for _, key := range []string{
		"tokenized", "secretary", "keys", "key_id", "pin", "otp", "encryption", "accessibility", "sessions", "passes",
	} {
		for sink, out := range logBoth(slog.String(key, "plainval")) {
			if !strings.Contains(out, "plainval") {
				t.Errorf("%s: %s was redacted: %s", sink, key, out)
			}
		}
	}
}

type namedKey [32]byte

// TestHandler_BinaryBytesAreOneTag: bytes that are not UTF-8 leave no trace of
// what they are. Treated as text, each printable one would stay in its place.
func TestHandler_BinaryBytesAreOneTag(t *testing.T) {
	t.Parallel()
	// Mostly printable, so that a leak shows; 0xff makes it invalid.
	raw := []byte("\xffPRINTABLE-PART-OF-A-RAW-KEY-XX\xff")
	if len(raw) != 32 {
		t.Fatalf("raw has %d bytes", len(raw))
	}
	arr := namedKey(raw)
	for name, v := range map[string]any{
		"[]byte":           raw,
		"named slice":      ed25519.PrivateKey(raw),
		"array":            arr,
		"pointer to array": &arr,
		"exported field":   struct{ K []byte }{raw},
		"unexported field": struct{ k namedKey }{arr},
		"slice of slices":  [][]byte{raw},
	} {
		for sink, out := range logBoth(slog.Any("v", v)) {
			if strings.Contains(out, "PRINTABLE") || strings.Contains(out, "80 82 73") {
				t.Errorf("%s, %s: part of the bytes is left: %s", sink, name, out)
			}
			if strings.Count(out, "[REDACTED:") != 1 || !strings.Contains(out, "[REDACTED:binary]") {
				t.Errorf("%s, %s: want one binary tag: %s", sink, name, out)
			}
		}
	}
}

// TestHandler_TextBytesStayText: the other direction. Text may hold newlines,
// NUL padding and characters outside ASCII, and the render cap may cut one of
// those in two.
func TestHandler_TextBytesStayText(t *testing.T) {
	t.Parallel()
	for _, v := range []any{
		[]byte("first line\nplain ending"),
		[]byte("caf\u00e9 plain ending"),
		[20]byte{'p', 'l', 'a', 'i', 'n', ' ', 'e', 'n', 'd', 'i', 'n', 'g'},
	} {
		for sink, out := range logBoth(slog.Any("v", v)) {
			if !strings.Contains(out, "plain ending") || strings.Contains(out, "[REDACTED:binary]") {
				t.Errorf("%s: %q was taken for binary: %s", sink, v, out)
			}
		}
	}
	for shift := range utf8.UTFMax {
		long := strings.Repeat("a", shift) + strings.Repeat("\U0001F600", 1<<16/4+1)
		var arr [1<<16 + 8]byte
		for i := range arr {
			arr[i] = 'a'
		}
		copy(arr[1<<16-shift:], "\U0001F600")
		for _, v := range []any{[]byte(long), arr} {
			for sink, out := range logBoth(slog.Any("v", v)) {
				if strings.Contains(out, "[REDACTED:binary]") {
					t.Errorf("%s: text cut at the cap (shift %d) was taken for binary", sink, shift)
				}
			}
		}
	}
}

// Types whose log form hides what another of their methods shows.
type (
	logOverString struct{ v string }
	logOverError  struct{ v string }
	logOverFormat struct{ v string }
	logOverText   struct{ v string }
)

func (l logOverString) String() string             { return l.v }
func (logOverString) LogValue() slog.Value         { return slog.StringValue("hidden") }
func (l logOverError) Error() string               { return l.v }
func (logOverError) LogValue() slog.Value          { return slog.StringValue("hidden") }
func (l logOverFormat) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, l.v) }
func (logOverFormat) LogValue() slog.Value         { return slog.StringValue("hidden") }
func (l logOverText) MarshalText() ([]byte, error) { return []byte(l.v), nil }
func (logOverText) LogValue() slog.Value           { return slog.StringValue("hidden") }

// TestHandler_LogValueComesFirst: a nested value is logged as its LogValue
// says, whatever other methods it has.
func TestHandler_LogValueComesFirst(t *testing.T) {
	t.Parallel()
	for _, v := range []any{
		logOverString{"plainval"}, logOverError{"plainval"}, logOverFormat{"plainval"}, logOverText{"plainval"},
	} {
		for _, nested := range []any{struct{ F any }{v}, []any{v}, map[string]any{"k": v}} {
			for sink, out := range logBoth(slog.Any("v", nested)) {
				if strings.Contains(out, "plainval") || !strings.Contains(out, "hidden") {
					t.Errorf("%s: %T: LogValue was not used: %s", sink, v, out)
				}
			}
		}
	}
}

// selfGroup resolves to a group that contains it. It gives up after a while, so
// that a Handler that never does fails this test and not the process.
type selfGroup struct{ calls *int }

func (g selfGroup) LogValue() slog.Value {
	*g.calls++
	if *g.calls > 500 {
		return slog.StringValue("gave up")
	}
	return slog.GroupValue(slog.String("note", "password=hunter2"), slog.Any("next", g))
}

// TestHandler_SelfContainingGroupEnds: what lies too deep is replaced by a tag,
// and what lies above it is still sanitized.
func TestHandler_SelfContainingGroupEnds(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log := slog.New(redact.NewHandler(slog.NewJSONHandler(&buf, nil), nil))
	calls := 0
	log.Info("m", "v", selfGroup{&calls})
	log.With("v", selfGroup{&calls}).Info("m")
	out := buf.String()
	if calls > 100 || !strings.Contains(out, "[REDACTED:depth]") {
		t.Errorf("LogValue was called %d times: %.300s", calls, out)
	}
	if strings.Contains(out, "hunter2") {
		t.Errorf("a value inside the nested groups was not sanitized: %.300s", out)
	}
}

// TestHandler_GroupsUpToTheLimitStay: sixteen groups inside one another are
// forwarded in full, and the seventeenth is not.
func TestHandler_GroupsUpToTheLimitStay(t *testing.T) {
	t.Parallel()
	nested := func(n int) slog.Attr {
		a := slog.String("leaf", "plainval")
		for range n {
			a = slog.Attr{Key: "g", Value: slog.GroupValue(a)}
		}
		return a
	}
	for sink, out := range logBoth(nested(16)) {
		if !strings.Contains(out, "plainval") {
			t.Errorf("%s: 16 groups were cut: %s", sink, out)
		}
	}
	for sink, out := range logBoth(nested(17)) {
		if strings.Contains(out, "plainval") || !strings.Contains(out, "[REDACTED:depth]") {
			t.Errorf("%s: 17 groups were not cut: %s", sink, out)
		}
	}
}

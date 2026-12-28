package redact

import (
	"bytes"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

type bigStringer struct{ s string }

func (b bigStringer) String() string { return b.s }

type bigMarshaler struct{ s string }

func (b bigMarshaler) MarshalText() ([]byte, error) { return []byte(b.s), nil }

// TestRender_CapBoundsASingleLargeValue pins that the render cap applies to
// one value, not only to the sum of many: a []byte, a String() result or a
// MarshalText result larger than the cap must not be copied into the builder
// whole and only then truncated by the Sanitizer. Logging a 100 MB slice would
// otherwise cost two more copies of it.
func TestRender_CapBoundsASingleLargeValue(t *testing.T) {
	t.Parallel()
	h := NewHandler(nil, nil)
	// Words: of a single run of letters, the cut would leave nothing.
	big := bytes.Repeat([]byte("x "), 2*renderCap)
	type named string
	type unexportedStr struct{ s string }
	cases := map[string]any{
		"bytes":                         big,
		"stringer":                      bigStringer{s: string(big)},
		"text marshaler":                bigMarshaler{s: string(big)},
		"struct with bytes":             struct{ B []byte }{B: big},
		"slice of bytes":                [][]byte{big, big},
		"struct with string":            struct{ S string }{S: string(big)},
		"struct with unexported string": unexportedStr{s: string(big)},
		"named string type":             named(big),
		"map of strings":                map[string]string{"k": string(big)},
	}
	for name, v := range cases {
		out := h.render(v, nil)
		if len(out) > renderCap+64 {
			t.Errorf("%s: rendered %d bytes, cap is %d", name, len(out), renderCap)
		}
		if len(out) < renderCap/2 {
			t.Errorf("%s: rendered only %d bytes; the cap cut far more than it should", name, len(out))
		}
	}
}

// TestRender_CapBoundsManyMembers is the cap over the other axis: many small
// members, each with a name. Once the cap is reached the names must stop as
// well as the values, or a map with a great many keys, or a slice of small
// structs, would write past it.
func TestRender_CapBoundsManyMembers(t *testing.T) {
	t.Parallel()
	h := NewHandler(nil, nil)
	const n = 50_000
	m := make(map[string]int, n)
	nested := make(map[int]struct{ A, B int }, n)
	for i := range n {
		m[fmt.Sprintf("member-%06d", i)] = i
		nested[i] = struct{ A, B int }{i, i}
	}
	type wide struct{ A, B, C, D, E, F, G, H int }
	cases := map[string]any{
		"map with many keys":      m,
		"map of small structs":    nested,
		"slice of small structs":  make([]wide, n),
		"one long map key":        map[string]int{string(bytes.Repeat([]byte("k "), 2*renderCap)): 1},
		"slice of maps":           []map[string]int{m, m},
		"struct holding the maps": struct{ M, N map[string]int }{m, m},
	}
	for name, v := range cases {
		out := h.render(v, nil)
		if len(out) > renderCap+64 {
			t.Errorf("%s: rendered %d bytes, cap is %d", name, len(out), renderCap)
		}
		if len(out) < renderCap/2 {
			t.Errorf("%s: rendered only %d bytes; the cap cut far more than it should", name, len(out))
		}
	}
}

// TestSelfRendering pins the type-level check behind the unexported-field
// rule: the interfaces fmt, slog and the encoders honour, on the type or on a
// pointer to it, and nothing else.
func TestSelfRendering(t *testing.T) {
	t.Parallel()
	type plain struct{ N int }
	type ptrStringer struct{}
	yes := []reflect.Type{
		reflect.TypeFor[bigStringer](),
		reflect.TypeFor[*bigStringer](),
		reflect.TypeFor[bigMarshaler](),
		reflect.TypeFor[error](),
		reflect.TypeFor[fmt.Stringer](),
		reflect.TypeFor[slog.LogValuer](),
		reflect.TypeFor[*valueReceiverFormatter](),
		reflect.TypeFor[valueReceiverFormatter](),
		reflect.TypeFor[pointerReceiverStringer](), // value type, method on *T: promoted through addressability
		reflect.TypeFor[*pointerReceiverStringer](),
	}
	no := []reflect.Type{
		reflect.TypeFor[plain](),
		reflect.TypeFor[*plain](),
		reflect.TypeFor[ptrStringer](),
		reflect.TypeFor[int](),
		reflect.TypeFor[[]byte](),
		reflect.TypeFor[map[string]string](),
		reflect.TypeFor[any](),
	}
	for _, typ := range yes {
		if !selfRendering(typ) {
			t.Errorf("%v: want self-rendering", typ)
		}
	}
	for _, typ := range no {
		if selfRendering(typ) {
			t.Errorf("%v: want NOT self-rendering", typ)
		}
	}
}

type valueReceiverFormatter struct{}

func (valueReceiverFormatter) Format(fmt.State, rune) {}

type pointerReceiverStringer struct{}

func (*pointerReceiverStringer) String() string { return "" }

// TestRender_CutIsMarked: a rendering past the cap is cut as a message past
// WithMaxLen is, with the marker and without the first part of a token.
func TestRender_CutIsMarked(t *testing.T) {
	t.Parallel()
	token := strings.Repeat("Ab9", 16)
	h := NewHandler(nil, NewSanitizer(DefaultRules(), WithMaxLen(0)))
	words := func(n int) string { return strings.Repeat("x ", n/2) }
	for name, v := range map[string]any{
		"slice":    []string{words(renderCap-20) + token, "next"},
		"bytes":    []byte(words(renderCap-20) + token),
		"struct":   struct{ A, B string }{words(renderCap-20) + token, "next"},
		"stringer": bigStringer{s: words(renderCap-20) + token},
	} {
		out := h.sanitizer.Sanitize(h.render(v, nil))
		if !strings.HasSuffix(out, "x "+truncatedTag) {
			t.Errorf("%s: ends in %q, want the text up to the token and the marker", name, out[len(out)-60:])
		}
	}

	// What fits is left alone, to the last byte.
	full := words(renderCap)
	if out := h.render([]byte(full), nil); out != full {
		t.Errorf("a value of the maximum size was changed: %d bytes, ends in %q", len(out), out[len(out)-60:])
	}
	if out, want := h.render([]byte(full+"y"), nil), full+truncatedTag; out != want {
		t.Errorf("one byte more: ends in %q", out[len(out)-60:])
	}
	// The cut is inside a character.
	split := "y" + strings.Repeat("é", renderCap/2)
	if out, want := h.render([]byte(split), nil), split[:renderCap-1]+truncatedTag; out != want {
		t.Errorf("cut in a character: ends in %q", out[len(out)-60:])
	}
}

package secmem

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Reflection follows unexported fields. These tests pin that it finds no way
// from an exported type into the secret area or its guard pages, where a read
// either faults, which no recover catches, or returns the secret.

// TestState_NoSliceForReflectionToFollow walks the types reachable from each
// exported type and fails on a byte slice, which is what reflect.DeepEqual,
// fmt and dump libraries would read through.
func TestState_NoSliceForReflectionToFollow(t *testing.T) {
	t.Parallel()
	seen := map[reflect.Type]bool{}
	var walk func(path string, typ reflect.Type)
	walk = func(path string, typ reflect.Type) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		switch typ.Kind() {
		case reflect.Slice:
			if typ.Elem().Kind() == reflect.Uint8 {
				t.Errorf("%s is a %v: reflection reads what it points to", path, typ)
			}
			walk(path+"[]", typ.Elem())
		case reflect.Pointer, reflect.Array:
			walk(path, typ.Elem())
		case reflect.Struct:
			for i := range typ.NumField() {
				f := typ.Field(i)
				walk(path+"."+f.Name, f.Type)
			}
		}
	}
	for _, typ := range []reflect.Type{
		reflect.TypeFor[SecureBuffer](),
		reflect.TypeFor[SecureArena](),
		reflect.TypeFor[ArenaSlot](),
		reflect.TypeFor[Secret](),
	} {
		walk(typ.Name(), typ)
	}
	if !seen[reflect.TypeFor[hiddenBytes]()] {
		t.Error("the walk did not reach the state's own fields; it proves nothing")
	}
}

const reflectSecret = "reflect-me-reflect-me-secret"

// reflectPair holds two objects of each kind with equal contents, prepared
// the same way.
type reflectPair struct {
	secrets [2]Secret
	bufs    [2]*SecureBuffer
	arenas  [2]*SecureArena
	slots   [2]*ArenaSlot
}

func newReflectPair(prepare func(*SecureBuffer) error, opts ...Option) (*reflectPair, error) {
	p := new(reflectPair)
	for i := range 2 {
		var err error
		if p.secrets[i], err = NewSecret([]byte(reflectSecret), opts...); err != nil {
			return p, err
		}
		if p.bufs[i], err = NewBuffer([]byte(reflectSecret), opts...); err != nil {
			return p, err
		}
		for _, b := range []*SecureBuffer{p.secrets[i].Buffer(), p.bufs[i]} {
			if err := prepare(b); err != nil {
				return p, err
			}
		}
		if p.arenas[i], err = NewArena(len(reflectSecret), 2, WithInsecureFallback()); err != nil {
			return p, err
		}
		if p.slots[i], err = p.arenas[i].Acquire(); err != nil {
			return p, err
		}
		if err := p.slots[i].WithBytes(func(b []byte) { copy(b, reflectSecret) }); err != nil {
			return p, err
		}
	}
	return p, nil
}

func (p *reflectPair) destroy() {
	for i := range 2 {
		_ = p.secrets[i].Destroy()
		_ = p.bufs[i].Destroy()
		_ = p.arenas[i].Destroy()
	}
}

// checkDeepEqual compares equal secrets the way a program compares two
// configurations. Two objects are different, whatever they hold; an object is
// equal to itself and to a copy of its handle.
func (p *reflectPair) checkDeepEqual() error {
	type config struct {
		name string
		val  any
	}
	var errs []error
	for _, c := range []struct {
		name string
		a, b any
		same bool
	}{
		{"Secret", p.secrets[0], p.secrets[1], false},
		{"*SecureBuffer", p.bufs[0], p.bufs[1], false},
		{"SecureBuffer", *p.bufs[0], *p.bufs[1], false},
		{"*SecureArena", p.arenas[0], p.arenas[1], false},
		{"*ArenaSlot", p.slots[0], p.slots[1], false},
		{"same Secret", p.secrets[0], p.secrets[0], true},
		{"copied SecureBuffer handle", *p.bufs[0], *p.bufs[0], true},
		{"copied SecureArena handle", *p.arenas[0], *p.arenas[0], true},
		{"copied ArenaSlot handle", *p.slots[0], *p.slots[0], true},
	} {
		if got := reflect.DeepEqual(config{"x", c.a}, config{"x", c.b}); got != c.same {
			errs = append(errs, fmt.Errorf("DeepEqual on %s = %v, want %v", c.name, got, c.same))
		}
	}
	return errors.Join(errs...)
}

// Types over the exported ones have none of their methods, so fmt prints them
// by reflection, as it does an unexported field.
type (
	definedBuffer SecureBuffer
	definedArena  SecureArena
	definedSlot   ArenaSlot
)

// checkFormat prints every kind by value in an unexported field, and as a
// defined type, under verbs that fit and verbs that do not. fmt answers a verb
// that does not fit a pointer by printing what it points to.
func (p *reflectPair) checkFormat() error {
	type holder struct {
		name   string
		secret Secret
		buf    SecureBuffer
		arena  SecureArena
		slot   ArenaSlot
	}
	decimal := strings.Trim(fmt.Sprintf("%d", []byte(reflectSecret)), "[]")
	forms := []string{
		reflectSecret,
		hex.EncodeToString([]byte(reflectSecret)),
		strings.ToUpper(hex.EncodeToString([]byte(reflectSecret))),
		base64.StdEncoding.EncodeToString([]byte(reflectSecret)),
		decimal,
	}
	var errs []error
	for _, v := range []any{
		holder{"n", p.secrets[0], *p.bufs[0], *p.arenas[0], *p.slots[0]},
		&holder{"n", p.secrets[0], *p.bufs[0], *p.arenas[0], *p.slots[0]},
		definedBuffer(*p.bufs[0]), definedArena(*p.arenas[0]), definedSlot(*p.slots[0]),
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%t", "%c", "%U", "%e", "%o", "%b"} {
			out := fmt.Sprintf(verb, v)
			for _, form := range forms {
				if strings.Contains(out, form) {
					errs = append(errs, fmt.Errorf("%s of a %T prints the secret", verb, v))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// checkReflection runs both checks on objects in each state a buffer can be at
// rest in. An access into the region kills the process where the platform has
// guard pages, so TestReflection_DoesNotReachTheRegion runs it in a child.
func checkReflection() error {
	for _, state := range []struct {
		name    string
		prepare func(*SecureBuffer) error
		opts    []Option
	}{
		{"open", func(*SecureBuffer) error { return nil }, nil},
		{"read-only", (*SecureBuffer).ReadOnly, nil},
		{"sealed", (*SecureBuffer).Seal, nil},
		{"closed at rest", func(*SecureBuffer) error { return nil }, []Option{WithClosedAtRest()}},
	} {
		p, err := newReflectPair(state.prepare, append(state.opts, WithInsecureFallback())...)
		if err == nil {
			err = errors.Join(p.checkDeepEqual(), p.checkFormat())
		}
		p.destroy()
		if err != nil {
			return fmt.Errorf("%s: %w", state.name, err)
		}
	}
	return nil
}

// TestHiddenBytes_RoundTrip pins what the accessors rely on: the same memory
// comes back, clamped, and only the zero value is nil.
func TestHiddenBytes_RoundTrip(t *testing.T) {
	t.Parallel()
	if (hiddenBytes{}).bytes() != nil || hideBytes(nil).bytes() != nil {
		t.Error("the zero value is not nil")
	}
	b := bytes.Repeat([]byte{7}, 32)
	got := hideBytes(b[4:8]).bytes()
	if len(got) != 4 || cap(got) != 4 || &got[0] != &b[4] {
		t.Errorf("round trip gave len %d cap %d at %p, want 4, 4 at %p", len(got), cap(got), got, &b[4])
	}
	if empty := hideBytes(b[:0:0]).bytes(); empty == nil || len(empty) != 0 {
		t.Error("a slice truncated to nothing must stay empty and non-nil, or its buffer reads as destroyed")
	}
}

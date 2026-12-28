package secmemcrypto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/deadpoets/secmem"
)

// TestRedacted_IsTheCores pins the text to what the core's types print.
func TestRedacted_IsTheCores(t *testing.T) {
	if core := (secmem.SecureBuffer{}).String(); core != redacted {
		t.Fatalf("the core prints %q, the key types %q", core, redacted)
	}
}

// TestRedact_KeyTypes prints every key type, by pointer and by value, with every
// letter fmt could be given as a verb and with slog, in each state of the key.
func TestRedact_KeyTypes(t *testing.T) {
	for _, c := range keySealCases {
		t.Run(c.name, func(t *testing.T) {
			k, _ := c.newKey(t)
			check := func(state string, v any) {
				t.Helper()
				same := func(how, got string) {
					t.Helper()
					if got != redacted {
						t.Errorf("%s, %T, %s: %q", state, v, how, got)
					}
				}
				for verb := 'A'; verb <= 'z'; verb++ {
					if verb > 'Z' && verb < 'a' {
						continue
					}
					if verb == 'T' || verb == 'p' || verb == 'w' {
						// fmt does not ask the value's methods for these, so
						// the most that can be asked is that no secret shows.
						for _, f := range []string{"%", "%+", "%#"} {
							got := fmt.Sprintf(f+string(verb), v)
							for _, seed := range []string{"60 60 60", "0x3c, 0x3c", "3c3c3c", "<<<"} { // sealTestSecret's
								if strings.Contains(got, seed) {
									t.Errorf("%s, %T, %s%c shows the key", state, v, f, verb)
								}
							}
						}
						continue
					}
					for _, flags := range []string{"", "+", "#", "012.3", "- "} {
						format := "%" + flags + string(verb)
						same(format, fmt.Sprintf(format, v))
					}
				}
				same("Sprint", fmt.Sprint(v))
				same("Errorf", fmt.Errorf("%v", v).Error())
				same("String", v.(fmt.Stringer).String())
				same("GoString", v.(fmt.GoStringer).GoString())
				same("LogValue", v.(slog.LogValuer).LogValue().Resolve().String())
				if got := fmt.Sprint([]any{v}); got != "["+redacted+"]" {
					t.Errorf("%s, %T, in a slice: %q", state, v, got)
				}
				for name, h := range map[string]func(io.Writer) slog.Handler{
					"slog text": func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
					"slog JSON": func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
				} {
					var out bytes.Buffer
					slog.New(h(&out)).Info("m", "k", v)
					line := strings.TrimSpace(out.String())
					if !strings.HasSuffix(line, "k="+redacted) && !strings.HasSuffix(line, `"k":"`+redacted+`"}`) {
						t.Errorf("%s, %T, %s: %s", state, v, name, line)
					}
				}
			}
			value := reflect.ValueOf(k).Elem().Interface()
			both := func(state string) {
				t.Helper()
				check(state, k)
				check(state, value)
			}
			both("open")
			sealSteps(t, k.Seal)
			both("sealed")
			sealSteps(t, k.Destroy)
			both("destroyed")
			check("zero", reflect.Zero(reflect.TypeOf(value)).Interface())
			if got := fmt.Sprintf("%v %s", c.null, c.null); got != "<nil> <nil>" {
				t.Errorf("nil pointer: %q, want what fmt prints for one", got)
			}
		})
	}
}

// TestRedact_InsideABorrow: printing a key takes no lock, so it works in the
// callback that has the key open.
func TestRedact_InsideABorrow(t *testing.T) {
	for _, c := range keySealCases {
		t.Run(c.name, func(t *testing.T) {
			k, buf := c.newKey(t)
			err := buf.WithBytesErr(func([]byte) error {
				if got := fmt.Sprint(k); got != redacted {
					return errors.New(got)
				}
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
}

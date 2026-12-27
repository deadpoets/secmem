package redact_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"

	"github.com/deadpoets/secmem/redact"
)

func TestConstructors_IgnoreNilOptions(t *testing.T) {
	t.Parallel()
	s := redact.NewSanitizer(redact.DefaultRules(), nil, redact.WithMaxLen(64), nil)
	if got := s.Sanitize("password=hunter2"); strings.Contains(got, "hunter2") {
		t.Errorf("a nil option disabled the rules: %q", got)
	}
	if got := s.Sanitize(strings.Repeat("word ", 40)); !strings.HasSuffix(got, "[REDACTED:truncated]") {
		t.Errorf("the option between two nil ones was not applied: %q", got)
	}

	var out bytes.Buffer
	h := redact.NewHandler(slog.NewTextHandler(&out, nil), nil, nil, redact.WithSensitiveKeys("badge"), nil)
	slog.New(h).Info("m", "badge", "1234", "password", "5678")
	if strings.Contains(out.String(), "1234") || strings.Contains(out.String(), "5678") {
		t.Errorf("a nil option cost the handler its keys: %s", out.String())
	}
}

// A missing pattern has to be found where the rules are built, not at the first
// log line, and never by leaving the rule out: that is a secret in the log.
func TestNewSanitizer_NilPatternPanics(t *testing.T) {
	t.Parallel()
	ok := regexp.MustCompile(`x`)
	for name, tc := range map[string]struct {
		build func()
		want  string
	}{
		"rule": {
			func() { redact.NewSanitizer([]redact.Rule{{Name: "ok", Pattern: ok}, {Name: "badge_number"}}) },
			`rule 1 ("badge_number")`,
		},
		"allowlist": {
			func() { redact.NewSanitizer(redact.DefaultRules(), redact.WithAllowlist([]*regexp.Regexp{ok, nil})) },
			"allowlist pattern 1",
		},
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if got := fmt.Sprint(recover()); !strings.Contains(got, tc.want) {
					t.Errorf("panic = %q, want one that names %s", got, tc.want)
				}
			}()
			tc.build()
		})
	}
}

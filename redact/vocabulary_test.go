package redact

import (
	"bytes"
	"log/slog"
	"regexp/syntax"
	"strings"
	"testing"
)

// TestHandler_KeyVocabularyCoversTheSanitizers: every key name that the
// Sanitizer's key=value, Authorization and Cookie rules recognise in text is
// also a sensitive attribute key. The names are generated from the rules'
// own patterns, so a name added to a rule is covered here without an edit.
func TestHandler_KeyVocabularyCoversTheSanitizers(t *testing.T) {
	t.Parallel()
	s := NewDefaultSanitizer()
	seen := map[string]bool{}
	for rule, pattern := range map[string]string{
		"password_field": passwordNames, "secret_field": secretNames, "token_field": tokenNames,
		"api_key_field": apiKeyNames, "auth_field": authNames,
		"authorization_header": authorizationNames, "cookie_header": cookieNames,
	} {
		re, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			t.Fatalf("%s: %v", rule, err)
		}
		for _, name := range spellings(t, re) {
			name = strings.Trim(name, "_-")
			if seen[name] {
				continue
			}
			seen[name] = true
			// The rules really do match it, or spellings has a mistake.
			if got := s.Sanitize(name + "=plainval"); strings.Contains(got, "plainval") {
				t.Errorf("%s: %q is not a name the text rules match: %q", rule, name, got)
			}
			var out bytes.Buffer
			// A number, so that only the key can get it redacted.
			slog.New(NewHandler(slog.NewTextHandler(&out, nil), s)).Info("m", slog.Int(name, 424242))
			if !strings.Contains(out.String(), keyTag) {
				t.Errorf("%s: %q is redacted in text but is not a sensitive attribute key: %s", rule, name, out.String())
			}
		}
	}
	for _, name := range []string{"password", "secret_access_key", "secretkey", "set-cookie", "proxy_authorization"} {
		if !seen[name] {
			t.Errorf("the generated names do not include %q: %v", name, seen)
		}
	}
}

// spellings returns every string that re matches. It fails the test on a
// construct that has no finite list of them.
func spellings(t *testing.T, re *syntax.Regexp) []string {
	t.Helper()
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpWordBoundary:
		return []string{""}
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpCharClass:
		var out []string
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				out = append(out, string(r))
			}
		}
		return out
	case syntax.OpQuest:
		return append([]string{""}, spellings(t, re.Sub[0])...)
	case syntax.OpAlternate:
		var out []string
		for _, sub := range re.Sub {
			out = append(out, spellings(t, sub)...)
		}
		return out
	case syntax.OpConcat:
		out := []string{""}
		for _, sub := range re.Sub {
			var next []string
			for _, head := range out {
				for _, tail := range spellings(t, sub) {
					next = append(next, head+tail)
				}
			}
			out = next
		}
		return out
	}
	t.Fatalf("no finite list of spellings for %v (%v)", re, re.Op)
	return nil
}

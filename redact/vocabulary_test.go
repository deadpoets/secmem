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
	for _, r := range []struct {
		rule, pattern string
		plural        bool
	}{
		{"password_field", passwordNames, false}, {"password_field", passwordPlurals, true},
		{"secret_field", secretNames, false}, {"secret_field", secretPlurals, true},
		{"token_field", tokenNames, false}, {"token_field", tokenPlurals, true},
		{"api_key_field", apiKeyNames, false}, {"api_key_field", apiKeyPlurals, true},
		{"auth_field", authNames, false},
		{"authorization_header", authorizationNames, false}, {"cookie_header", cookieNames, false},
	} {
		rule := r.rule
		// The guard before a name is not part of it.
		re, err := syntax.Parse(strings.ReplaceAll(r.pattern, wordStart, ""), syntax.Perl)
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
			// A word that no rule matches, so that only the key can get it redacted.
			log := slog.New(NewHandler(slog.NewTextHandler(&out, nil), s))
			log.Info("m", slog.String(name, "plainval"))
			if !strings.Contains(out.String(), keyTag) {
				t.Errorf("%s: %q is redacted in text but is not a sensitive attribute key: %s", rule, name, out.String())
			}
			// A number too, except under a plural, where it is a count. There the
			// text rule has to agree. (secret_keys has the component "secret".)
			out.Reset()
			log.Info("m", slog.Int(name, 424242))
			singular := strings.HasPrefix(name, "secret") && strings.ContainsAny(name, "_-")
			if want := !r.plural || singular; strings.Contains(out.String(), keyTag) != want {
				t.Errorf("%s: %q with a number: %s", rule, name, out.String())
			}
			if got := s.Sanitize(name + "=424242 x"); strings.Contains(got, "424242") != r.plural {
				t.Errorf("%s: %q with a number, in text: %q", rule, name, got)
			}
		}
	}
	for _, name := range []string{"password", "secret_access_key", "secretkey", "set-cookie", "proxy_authorization", "tokens", "apikeys", "encryption_key"} {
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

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
		{"printed slice under a plural", "{Tokens:[FIRST SECOND] N:1}", []string{"FIRST", "SECOND"}},
		{"text after the list", "password=[FIRST]SECOND", []string{"FIRST", "SECOND"}},
		{"list cut off", `{"password": ["FIRST", "SEC`, []string{"FIRST", "SEC"}},

		// Quotes that never close, as truncation leaves them.
		{"double", `{"password":"correct horse batt`, []string{"correct", "horse", "batt"}},
		{"double, cut in an escape", `{"password":"correct horse\`, []string{"correct", "horse"}},
		{"single", `{'password': 'correct horse batt`, []string{"correct", "horse", "batt"}},
		{"JSON-escaped", `{\"password\":\"correct horse batt`, []string{"correct", "horse", "batt"}},
		{"JSON-escaped, cut in the closer", `{\"password\":\"correct horse\`, []string{"correct", "horse"}},
		{"Authorization", `{"Authorization":"Bearer tok horse`, []string{"tok", "horse"}},
		{"Authorization list", `map[Authorization:[Bearer tok`, []string{"tok"}},
		{"Cookie", `{"Cookie":"a=FIRST; b=c SECOND`, []string{"FIRST", "SECOND"}},

		// Userinfo with an unescaped @ in the password.
		{"at sign in a URL password", "postgres://u:FIRST@SECOND@db/prod", []string{"FIRST", "SECOND"}},

		// Colour codes around the key, as logrus and zerolog write them.
		{"coloured key", "\x1b[36mpassword\x1b[0m=hunter2", []string{"hunter2"}},
		{"coloured guarded key", "\x1b[36mapi_key\x1b[0m=hunter2", []string{"hunter2"}},
		{"coloured key and separator", "\x1b[36mtoken=\x1b[0mhunter2", []string{"hunter2"}},
		{"coloured JSON", "\x1b[34;1m\"password\"\x1b[0m\x1b[1;39m:\x1b[0m \x1b[0;32m\"correct horse\"\x1b[0m", []string{"correct", "horse"}},
		{"coloured Authorization", "\x1b[36mauthorization\x1b[0m=Bearer hunter2", []string{"hunter2"}},

		// Authorization schemes with parameters.
		{"Digest", `Authorization: Digest username="bob", realm="my realm", nonce="NONCE", uri="/", response="RESPONSE", qop=auth, nc=00000001, cnonce="CNONCE"`,
			[]string{"bob", "NONCE", "RESPONSE", "CNONCE"}},
		{"Digest in a header map", header("Authorization", `Digest username="bob", response="RESPONSE"`), []string{"bob", "RESPONSE"}},
		{"Digest cut off", `Authorization: Digest realm="x", response="RESPONSE and`, []string{"RESPONSE", "and"}},
		{"SigV4", "Authorization: AWS4-HMAC-SHA256 Credential=AKID/s3, SignedHeaders=host;date, Signature=abc123", []string{"AKID", "abc123"}},

		// Names.
		{"plurals", "passwords=P1 secrets=P2 tokens=P3 api_keys=P4 privateKeys=P5", []string{"P1", "P2", "P3", "P4", "P5"}},
		{"plural, value starts with digits", "tokens=5f3a tokens=1234-abcd", []string{"5f3a", "1234", "abcd"}},
		{"suffixes", "password_confirmation=P1 passwordConfirm=P2 DB_PASSWORD_PROD=P3 password2=P4 API_KEY_OLD=P5", []string{"P1", "P2", "P3", "P4", "P5"}},
		{"encryption", "encryption_key=P1", []string{"P1"}},
		// The headers are split so that gitleaks does not take two test texts for a key.
		{"PEM cut off before its footer", "-----BEGIN " + "PRIVATE KEY-----\nshortbody\nlastline", []string{"shortbody", "lastline"}},
		{"PGP armour", "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n\nshortbody\n-----END PGP PRIVATE KEY BLOCK-----", []string{"shortbody"}},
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

// TestSanitize_NewShapesSpareTheRest is the other direction for the rules in
// TestSanitize_WholeValue: what stands next to a credential, and text that only
// looks like one.
func TestSanitize_NewShapesSpareTheRest(t *testing.T) {
	t.Parallel()
	s := redact.NewDefaultSanitizer()
	for _, in := range []string{
		// Counts, not credentials.
		"tokens: 512, max_tokens=4096 prompt_tokens: 12 tokens=512/4096 tokens: 1,024",
		`{"usage":{"total_tokens":512,"model":"m"}}`,
		"found 3 secrets: 2 passwords: 1",
		// Names that go on after the credential's.
		"password_hash_algorithm=bcrypt password_reset=true api_key_id=7 token_type=Bearer",
		"oauth2: cannot fetch token",
		"pass2: ok, pass 3: ok",
		"opinion: yes, spin=3, pinned: true, otp: enabled, tokenizer=bpe",
		// URLs without a password.
		"https://host:443/path/@user and https://host/a:b@c",
		"list [a b] and it's quoted 'like this'",
	} {
		if got := s.Sanitize(in); got != in {
			t.Errorf("altered:\n in:  %q\n out: %q", in, got)
		}
	}
	for _, c := range []struct{ in, kept string }{
		{"map[Set-Cookie:[a=1 b=2] User-Agent:[curl/8]]", "User-Agent:[curl/8]"},
		{"{Tokens:[a b] User:bob}", "User:bob"},
		{`{"tokens":512,"token":"abc","user":"bob"}`, `"tokens":512`},
		{"Authorization: Digest a=\"b\", c=d\nHost: example.com", "Host: example.com"},
		{"Authorization: Basic dXNlcg=\nHost: example.com", "Host: example.com"},
		{`{"dsn": "postgres://u:p@h/x", "mail": "a@b.example"}`, "a@b.example"},
		{`{"dsn":"postgres://u:p@h","mail":"a@b.example"}`, "a@b.example"},
	} {
		if got := s.Sanitize(c.in); !strings.Contains(got, c.kept) {
			t.Errorf("Sanitize(%q) = %q, want %q kept", c.in, got, c.kept)
		}
	}
	if got := s.Sanitize(`{"tokens":512,"token":"abc"}`); strings.Contains(got, "abc") {
		t.Errorf("the count hid the credential after it: %q", got)
	}
}

// TestSanitize_CutInsideAToken: a token that the length limit cuts in two is
// dropped, since what is left of it is too short for the rules to know.
func TestSanitize_CutInsideAToken(t *testing.T) {
	t.Parallel()
	const marker = "[REDACTED:truncated]"
	for _, token := range []string{sha256hex, strings.Repeat("Ab9", 15), sampleJWT} {
		for cut := 1; cut < len(token); cut++ {
			head := "some words, id: "
			s := redact.NewSanitizer(redact.DefaultRules(), redact.WithMaxLen(len(head)+cut))
			if got, want := s.Sanitize(head+token+" more"), head+marker; got != want {
				t.Fatalf("cut after %d characters of %q: got %q, want %q", cut, token, got, want)
			}
		}
	}
	// A cut between words drops nothing.
	s := redact.NewSanitizer(redact.DefaultRules(), redact.WithMaxLen(9))
	if got, want := s.Sanitize("some word and more"), "some word"+marker; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// The default limit, and a quoted value across it: the marker stays.
	in := strings.Repeat("word ", 812) + `"password":"correct horse battery staple"`
	got := redact.NewDefaultSanitizer().Sanitize(in)
	if strings.Contains(got, "horse") || strings.Contains(got, "correct") {
		t.Errorf("part of the value is left: %q", got[len(got)-80:])
	}
	if !strings.HasSuffix(got, "[REDACTED:password_field]"+marker) {
		t.Errorf("want the password tag and the truncation marker at the end: %q", got[len(got)-80:])
	}
}

// TestSanitize_URLParseErrorIsDocumented pins a gap the package documents: an
// unescaped "/" ends the authority, so nothing says that a password came before
// it. If this starts to fail, correct the list of what is not covered.
func TestSanitize_URLParseErrorIsDocumented(t *testing.T) {
	t.Parallel()
	in := `parse "postgres://u:p/SECRET@db": invalid port ":p" after host` // from url.Parse
	if got := redact.NewDefaultSanitizer().Sanitize(in); got != in {
		t.Errorf("now covered: %q", got)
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
		"password=[a ", "tokens=[a ", "Authorization: [a ", "Cookie: [a ",
		`password=["a\" `, `password="a\" `, `password=\"a `, `password=\"a" `, "password='a ",
		"password \x1b[0m", "\x1b[", "tokens=1,", `Authorization: Digest a="b `,
		"Authorization: Digest a=b, ", "Cookie: a; ", "http://a:b@", `http://a:"b@`,
		"-----BEGIN PRIVATE KEY----- ",
	} {
		timeSmall := timeSanitize(s, strings.Repeat(unit, 2<<10/len(unit)))
		timeLarge := timeSanitize(s, strings.Repeat(unit, 20<<10/len(unit)))
		// Linear is 10, quadratic 100. Below 20 ms the clock is too coarse.
		if timeLarge > 40*timeSmall && timeLarge > 20*time.Millisecond {
			t.Errorf("%q repeated: 2 KB took %v, 20 KB %v", unit, timeSmall, timeLarge)
		}
	}
}

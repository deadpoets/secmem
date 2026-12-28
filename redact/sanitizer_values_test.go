package redact_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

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

		// net/http quotes a cookie value with a space or a comma in it.
		{"cookie after a quoted one", `Cookie: a="FIRST y"; sid=SECOND; z=1`, []string{"FIRST", "y", "SECOND", "z=1"}},
		{"quoted cookie after another", `Cookie: a=1; b="FIRST, y"; sid=SECOND`, []string{"FIRST", "y", "SECOND"}},
		{"text after the quoted cookie", `Cookie: a="x"FIRST; sid=SECOND`, []string{"FIRST", "SECOND"}},
		{"quoted cookie, JSON-escaped", `"msg":"got Cookie: a=\"FIRST y\"; sid=SECOND"`, []string{"FIRST", "y", "SECOND"}},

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
	if raceEnabled {
		return // many times slower, and the detector has nothing to add
	}
	s := redact.NewSanitizer(redact.DefaultRules(), redact.WithAllowlist(redact.DefaultAllowlist()), redact.WithMaxLen(0))
	for _, unit := range []string{
		"password=[a ", "tokens=[a ", "Authorization: [a ", "Cookie: [a ",
		`password=["a\" `, `password="a\" `, `password=\"a `, `password=\"a" `, "password='a ",
		"password \x1b[0m", "\x1b[", "tokens=1,", `Authorization: Digest a="b `,
		"Authorization: Digest a=b, ", "Cookie: a; ", "http://a:b@", `http://a:"b@`,
		`http://a:"b`, `a:"b"c`, `Cookie: a="b `, `Cookie: a="b";`, `Cookie: a=\"b c`,
		`&key=a\`, `\u0026key=\u00`, `?key=a\u002`, `"password":null`, `"tokens" : true,`,
		"-----BEGIN PRIVATE KEY----- ",
	} {
		// Linear is 1, quadratic 10.
		small := strings.Repeat(unit, 2<<10/len(unit))
		if ratio, slow := slowerThan(4, s, small, 10, strings.Repeat(small, 10), 1); slow {
			t.Errorf("%q repeated: 20 KB takes %.1f times as long as ten times 2 KB", unit, ratio)
		}
	}
}

// TestSanitize_CompactJSONKeepsTheOtherFields: in JSON without spaces, a field
// that holds no credential must not take the fields after it along.
func TestSanitize_CompactJSONKeepsTheOtherFields(t *testing.T) {
	t.Parallel()
	s := redact.NewDefaultSanitizer()
	for _, c := range []struct{ in, want string }{
		// A port is not a password because a later field has an "@".
		{`{"addr":"redis://cache:6379","retries":3,"owner":"ops@example.com"}`, `{"addr":"redis://cache:6379","retries":3,"owner":"ops@example.com"}`},
		{`{"a":["redis://cache:6379"],"owner":"ops@example.com"}`, `{"a":["redis://cache:6379"],"owner":"ops@example.com"}`},
		{`{\"addr\":\"redis://cache:6379\",\"owner\":\"ops@example.com\"}`, `{\"addr\":\"redis://cache:6379\",\"owner\":\"ops@example.com\"}`},
		// null, true and false.
		{`{"requires_auth":true,"status":500,"err":"disk full"}`, `{"requires_[REDACTED:auth_field],"status":500,"err":"disk full"}`},
		{`{"tokens":null,"model":"m"}`, `{"[REDACTED:token_field],"model":"m"}`},
		{`{"password":false,"n":1}`, `{"[REDACTED:password_field],"n":1}`},
		{`{\"secret\":null,\"n\":1}`, `{\"[REDACTED:secret_field],\"n\":1}`},
		{`[{"api_key":null},{"n":1}]`, `[{"[REDACTED:api_key_field]},{"n":1}]`},
		{`{"Authorization":null,"status":500}`, `{"[REDACTED:authorization_header],"status":500}`},
		{`{"cookie":null,"status":500}`, `{"[REDACTED:cookie_header],"status":500}`},
		{`{"set_cookie":false,"status":500}`, `{"[REDACTED:cookie_header],"status":500}`},
		// Only as a whole value.
		{`"password":true-SECRET n=1`, `"[REDACTED:password_field] n=1`},
		{`"password":nullSECRET n=1`, `"[REDACTED:password_field] n=1`},
		{`"Cookie": trueid=1; sid=SECRET x`, `"[REDACTED:cookie_header] x`},
		{`"Cookie": null; sid=SECRET x`, `"[REDACTED:cookie_header] x`},
		{`"Cookie": true_id="a b"; sid=SECRET x`, `"[REDACTED:cookie_header] x`},
		{`"Authorization": TrueLayer SECRET x`, `"[REDACTED:authorization_header] x`},
		{`"Authorization": Falsex a="1", response="SECRET" x`, `"[REDACTED:authorization_header] x`},
		{`password=true,SECRET n=1`, `[REDACTED:password_field] n=1`},
	} {
		if got := s.Sanitize(c.in); got != c.want {
			t.Errorf("Sanitize(%q)\n got:  %q\n want: %q", c.in, got, c.want)
		}
	}
}

// TestSanitize_QuoteInAURLPassword: a quote in a password does not end it.
// The last two are the gap that the package documents; if they start to fail,
// correct the list of what is not covered.
func TestSanitize_QuoteInAURLPassword(t *testing.T) {
	t.Parallel()
	s := redact.NewDefaultSanitizer()
	for _, c := range []struct{ in, want string }{
		{`redis://u:pa"@h`, `redis://u:[REDACTED:url_password]@h`},
		{`{"u":"redis://u:pa\"@h"}`, `{"u":"redis://u:[REDACTED:url_password]@h"}`},
		{`redis://u:"SEC"RET"@h`, `redis://u:[REDACTED:url_password]@h`},
		{`redis://u:SEC@"RET@h`, `redis://u:[REDACTED:url_password]@h`},
		{`redis://u:"@SECRET@h/0`, `redis://u:[REDACTED:url_password]@h/0`},
		{`redis://u:"@h/0`, `redis://u:[REDACTED:url_password]@h/0`},
		{`redis://u:pa",SECRET@h`, `redis://u:pa",SECRET@h`},
		{`redis://u:pa":SECRET@h`, `redis://u:pa":SECRET@h`},
	} {
		if got := s.Sanitize(c.in); got != c.want {
			t.Errorf("Sanitize(%q)\n got:  %q\n want: %q", c.in, got, c.want)
		}
	}
}

// TestSanitize_EscapedAmpersandInAURL: encoding/json writes "&" as \u0026, and
// HTML as &amp;.
func TestSanitize_EscapedAmpersandInAURL(t *testing.T) {
	t.Parallel()
	s := redact.NewDefaultSanitizer()
	const tag = "[REDACTED:url_query_credential]"
	logged, err := json.Marshal(map[string]string{"url": "https://h/cb?state=x&code=SECRET&key=SECRET2&n=1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ in, want string }{
		{string(logged), `{"url":"https://h/cb?state=x\u0026code=` + tag + `\u0026key=` + tag + `\u0026n=1"}`},
		{`https://h/cb?state=x&amp;code=SECRET&amp;n=1`, `https://h/cb?state=x&amp;code=` + tag + `&amp;n=1`},
		{`{\"url\":\"https://h/cb?code=SECRET\",\"n\":1}`, `{\"url\":\"https://h/cb?code=` + tag + `\",\"n\":1}`},
		// Any other backslash is part of the value.
		{`h?key=ab\cdSECRET x`, `h?key=` + tag + ` x`},
		{`h?key=ab\u002bSECRET x`, `h?key=` + tag + ` x`},
		{`h?key=ab\u1234SECRET x`, `h?key=` + tag + ` x`},
		{`h?key=ab\u0416SECRET x`, `h?key=` + tag + ` x`},
		{`h?key=ab\u00e9SECRET x`, `h?key=` + tag + ` x`},
		{`h?key=ab\uSECRET x`, `h?key=` + tag + ` x`},
		{`h?key=ab\\SECRET x`, `h?key=` + tag + ` x`},
	} {
		if got := s.Sanitize(c.in); got != c.want {
			t.Errorf("Sanitize(%q)\n got:  %q\n want: %q", c.in, got, c.want)
		}
	}
}

// TestRuleNames pins the names of the built-in rules. The package promises to
// keep them, so this list only grows.
func TestRuleNames(t *testing.T) {
	t.Parallel()
	have := map[string]bool{}
	for _, r := range append(redact.DefaultRules(), redact.CommonProviderRules()...) {
		have[r.Name] = true
	}
	for _, name := range []string{
		"pem_private_key", "authorization_header", "cookie_header", "url_password",
		"password_field", "secret_field", "token_field", "api_key_field", "auth_field",
		"url_query_credential", "jwt", "bearer_token",
		"crlf_injection", "ansi_escape", "shell_variable", "shell_command",
		"base64_secret", "hex_secret",
		"github_pat", "github_oauth", "github_user", "github_server", "github_refresh",
		"github_fine_grained_pat", "gitlab_pat", "openai_key", "aws_access_key_id",
		"aws_secret_access_key", "slack_token",
	} {
		if !have[name] {
			t.Errorf("no built-in rule is named %q", name)
		}
	}
}

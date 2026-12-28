// Package redact sanitizes strings destined for logs and other text sinks:
// it masks credential-shaped substrings and neutralizes log-injection
// sequences (CWE-117). It is the boundary-level complement to
// [github.com/deadpoets/secmem.Secret]: where Secret makes a held value
// self-redacting, redact scrubs free-form text that has already been assembled
// (a log line, an error message). Use a [Sanitizer] on single strings, or
// install a [Handler] to cover a whole log/slog logger.
//
// HONESTY — what this is and is not:
//
//   - It is a safety net, NOT a guarantee, and it misses things. Pattern matching
//     catches credential SHAPES (known token formats, key=value pairs, high
//     entropy); it cannot catch a secret that looks like ordinary prose, and
//     a determined format will always slip a regex. Never rely on it as the
//     only thing between a secret and a log — keep secrets in a
//     [github.com/deadpoets/secmem.SecureBuffer] or
//     [github.com/deadpoets/secmem.Secret] and never format them in the
//     first place. redact exists to reduce blast radius when that discipline
//     slips, not to license slipping.
//
//   - Every call to [Sanitizer.Sanitize] makes ordinary heap copies of the
//     UNREDACTED text on its way to the redacted one: the input string the
//     caller built, the intermediate result of each pass, and every regexp
//     scratch buffer. None of them is wiped — Go strings cannot be — so the
//     secret the sanitizer removed from the log line is still in process
//     memory until the collector reclaims those copies. This is inherent to
//     operating on strings and is the reason redact is a backstop rather than
//     a place to hold secrets.
//
//   - The default rules are deliberately GENERIC: key=value credentials
//     (password, secret, token, api_key, auth and their common spellings),
//     Authorization and Cookie header values, URL userinfo passwords and
//     credential-bearing query parameters, JWTs, bare Bearer tokens, PEM
//     private-key blocks, CWE-117 injection, and high-entropy heuristics.
//     Named third-party token formats (GitHub, GitLab, OpenAI, cloud
//     providers) live in [CommonProviderRules] and are OFF by default — bolt
//     them on when you know your log stream carries them.
//
//   - Covered: the shapes above, in plain, quoted, JSON-escaped, `=>` and
//     `%3D`-separated forms, under a single-quoted or bracketed key
//     (`user[password]=`), with terminal colour codes around the key, and with
//     a value that is a bracketed list, as fmt prints a slice and a header map
//     (`map[Authorization:[Bearer x]]`, `map[Set-Cookie:[a=1 b=2]]`) and JSON an
//     array. An opening quote or bracket that is never closed, and a private
//     key header without its footer, take the rest of the text with them,
//     because that is what a cut-off value looks like. Ordinary messages can
//     lose text too: a parser's `unexpected token: [ at line 3, column 5` loses
//     everything from the bracket on, and `--- PASS: TestFoo`,
//     `auth: login failed` and `tokens: 12k used` lose the word after the colon.
//
//   - NOT covered, in text:
//     a credential whose key and value are separated across two log
//     attributes (`"k", "password=", "v", "x"`), or by a space only, as in a
//     command line (`--password hunter2`, a printed [os/exec.Cmd]);
//     the second and later words of an unquoted value (`password: correct
//     horse`, a struct printed with %+v), and in a Cookie line the cookies after
//     an unquoted value with a space;
//     what follows null, true or false and a ",", "}" or "]" after a quoted key
//     (`"password":true,SECRET`), which is taken for the next field of JSON;
//     a list inside a list, or a list element that contains "]", past the
//     first "]";
//     a DSN with no scheme (`user:pw@tcp(db:3306)/x`), a printed
//     [net/url.Userinfo], a token in the user-name place of a URL
//     (`https://TOKEN@host`), and a URL password with an unescaped "/", "?" or
//     "#" in it, which ends the part of the URL a password can be in, with a
//     double quote followed directly by ",", ":", "}" or "]", which is taken for
//     the end of a JSON string, or with punctuation in it where the length limit
//     cuts it;
//     a secret embedded in prose with no key and no recognizable format; a
//     low-entropy or short secret (fewer than 40 base64/hex characters) with
//     no key; a long keyless token the entropy rules do not recognise,
//     because an unpadded run must mix upper case, lower case and a digit
//     and a hex run must stand as a word of its own — so a single-case
//     token (base32 or bech32, an age "AGE-SECRET-KEY-1…") and hex glued to
//     a prefix by an underscore ("dop_v1_<64 hex>") pass unless a rule
//     names their format; a key name outside the built-in list unless you
//     add a rule — "pin" and "otp" are left out because they are ordinary words
//     too, and a name with a word after it passes (`password_hash=`,
//     `token_type=`) except for a few such as `password_confirmation=` and
//     `DB_PASSWORD_PROD=`; a number under a plural name (`tokens: 512`), which is
//     taken for a count; a PEM body whose header was cut off before the
//     sanitizer saw it.
//
//   - The [Handler] adds KEY-based redaction for structured log
//     attributes, which catches any value under a credential-shaped key but
//     not one logged under an innocent key.
//
// # What v1 freezes
//
// The Go API: names, signatures, and what the options do. Also the [Rule.Name]
// of every built-in rule: a program can pick rules from [DefaultRules] and
// [CommonProviderRules] by name. NOT which strings are redacted. A minor
// release may add rules, sensitive keys and token formats, and may change a rule
// to catch more or to spare harmless text, so the same input can give a
// different output after an upgrade. Do not parse the output or compare it with
// a stored copy. A program that needs a fixed set passes its own [Rule] list to
// [NewSanitizer], and its own keys to [NewHandler] with
// [WithoutDefaultSensitiveKeys].
//
// The package is stdlib-only and safe for concurrent use: a [Sanitizer] is
// immutable after construction. [NewSanitizer] copies the rule and allowlist
// slices it is given, and a [SanitizerOption] configures only the
// constructor, so nothing the caller holds can change a built Sanitizer. (The
// compiled patterns and [Rule.Filter] functions are shared, not copied; a
// [regexp.Regexp] is safe for concurrent use and a Filter must be.)
package redact

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Category classifies why a [Rule] exists — useful for building or filtering
// a rule set (e.g. "injection only", "everything except entropy").
type Category string

const (
	// CategoryInjection covers CWE-117 log-injection neutralization (CRLF,
	// ANSI CSI escapes, ${…} and $(…) shell expansions). Not a secrecy control.
	CategoryInjection Category = "injection"

	// CategorySecret covers credential-shaped substrings — key=value pairs
	// and known token formats.
	CategorySecret Category = "secret"

	// CategoryEntropy covers high-entropy heuristics (long base64/hex runs).
	// Lowest confidence; allowlist-gated to spare legitimate hashes and IDs.
	CategoryEntropy Category = "entropy"
)

// Rule is one sanitization rule: a regex whose matches are replaced by a tag.
type Rule struct {
	// Name identifies the rule and is part of the default tag (e.g.
	// "github_pat"). The names of the built-in rules are kept throughout v1;
	// a minor release may add rules with new names.
	Name string
	// Category classifies why the rule exists.
	Category Category
	// Pattern detects the sensitive substring. It must not be nil.
	Pattern *regexp.Regexp
	// Tag is the replacement. Defaults to "[REDACTED:<Name>]" when empty. It
	// is expanded with [regexp.Regexp.Expand] semantics, so "${1}" re-emits
	// the first submatch — the built-in URL rules use that to keep the part of
	// a match that is not the credential. Write "$$" for a literal dollar.
	Tag string
	// Filter, when non-nil, is consulted for every match of Pattern and the
	// match is replaced only if it returns true. It exists for heuristics a
	// regex cannot express (the built-in base64 rule uses it to require a
	// mixed-case, digit-bearing run before it will redact an unpadded one).
	// It must be safe for concurrent use.
	Filter func(match string) bool
}

// tag returns the effective replacement for r.
func (r Rule) tag() string {
	if r.Tag != "" {
		return r.Tag
	}
	return "[REDACTED:" + r.Name + "]"
}

// Sanitizer applies an ordered set of rules to a string. It is immutable
// after construction — [NewSanitizer] copies its inputs and no
// [SanitizerOption] can reach a built Sanitizer — and safe for concurrent use.
// Construct one with NewSanitizer, [NewDefaultSanitizer] or
// [NewStrictSanitizer]; the zero value has no rules and redacts no credentials.
type Sanitizer struct {
	rules     []Rule
	allowlist []*regexp.Regexp
	maxLen    int
}

// SanitizerOption configures a [Sanitizer] at construction, as
// [HandlerOption] configures a [Handler]. It acts on the constructor's
// settings, never on a built Sanitizer, which no option can change.
type SanitizerOption func(*sanitizerConfig)

// sanitizerConfig collects the effects of Options.
type sanitizerConfig struct {
	allowlist []*regexp.Regexp
	maxLen    int
}

// truncatedTag is appended to a message cut by [WithMaxLen].
const truncatedTag = "[REDACTED:truncated]"

// WithMaxLen caps the length of the text the rules run over and of the
// output. A message longer than n bytes is cut at n (backing up to a UTF-8
// rune boundary) BEFORE any rule runs, and the cut is suffixed with
// "[REDACTED:truncated]"; that is what bounds the work a hostile input can
// cause. If the cut falls inside a run of the characters tokens are made of
// (letters, digits and "-._~+/"), the start of that run is dropped too: the rules
// recognise a token by its length or its end, and would let half of one pass. The result is cut again the same way if replacement tags grew it
// past n, so the output is never longer than n plus the marker. Zero or a
// negative n disables truncation. The constructor default is 4096. Whatever n
// is, [Handler] cuts the text it makes of a [log/slog.KindAny] value at 64 KiB,
// in the same way.
func WithMaxLen(n int) SanitizerOption {
	return func(c *sanitizerConfig) { c.maxLen = n }
}

// WithAllowlist sets patterns that exempt a [CategoryEntropy] match from
// redaction. Each pattern is matched over the whole message once; an entropy
// match is spared when an allowlist match ends exactly where it begins (a
// label such as "commit=" directly before a hash) or contains it entirely (a
// pattern that matches label and value together). Only entropy matches
// consult the allowlist. The slice is copied; changing it afterwards does not
// change the Sanitizer. A nil pattern makes [NewSanitizer] panic.
func WithAllowlist(patterns []*regexp.Regexp) SanitizerOption {
	return func(c *sanitizerConfig) { c.allowlist = patterns }
}

// NewSanitizer builds a Sanitizer from rules and options. Rules are applied in
// slice order, so put higher-confidence rules first. The rules slice is
// copied, so the Sanitizer is unaffected by later changes to it. The default
// max length is 4096 bytes. A nil option is ignored.
//
// It panics if a rule or an allowlist entry has a nil pattern, as
// [regexp.MustCompile] does for a pattern that does not compile: rules are
// written in the program, and a rule left out instead would be a secret in the
// log that nobody hears about.
func NewSanitizer(rules []Rule, opts ...SanitizerOption) *Sanitizer {
	cfg := sanitizerConfig{maxLen: 4096}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	for i, r := range rules {
		if r.Pattern == nil {
			panic(fmt.Sprintf("redact.NewSanitizer: rule %d (%q) has a nil Pattern", i, r.Name))
		}
	}
	for i, p := range cfg.allowlist {
		if p == nil {
			panic(fmt.Sprintf("redact.NewSanitizer: allowlist pattern %d is nil", i))
		}
	}
	return &Sanitizer{
		rules:     slices.Clone(rules),
		allowlist: slices.Clone(cfg.allowlist),
		maxLen:    cfg.maxLen,
	}
}

// maxSanitizePasses bounds the fixpoint iteration in [Sanitizer.Sanitize]. The
// built-in tags match no built-in rule, so convergence is normally 1–3 passes;
// the bound guards against a rule set whose tags do.
const maxSanitizePasses = 16

// Sanitize applies every rule to message and returns the result. It repeats the
// rules until nothing changes, because a replacement tag creates a word
// boundary, which can let a rule match on a later pass what it could not on the
// first. With the built-in rules it is therefore idempotent —
// Sanitize(Sanitize(x)) == Sanitize(x). A custom rule whose tag is itself
// matched by a rule may never settle; Sanitize then stops after 16 passes.
// An over-length message is truncated before the first pass
// (see [WithMaxLen]); control characters are replaced and an over-length
// result is truncated within each pass.
func (s *Sanitizer) Sanitize(message string) string {
	if message == "" {
		return message
	}
	prev := s.truncate(message)
	for i := 0; i < maxSanitizePasses; i++ {
		cur := s.onePass(prev)
		if cur == prev {
			return cur // fixpoint reached
		}
		prev = cur
	}
	return prev
}

// tokenByte reports whether c can be part of an unbroken token: RFC 6750's
// token68 characters without the padding.
func tokenByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		strings.IndexByte("-._~+/", c) >= 0
}

// truncate cuts m to maxLen bytes with [cutText].
// A string that is already a truncation result — it ends with the marker and
// the text before it fits — is left alone, which is what keeps Sanitize
// idempotent when the rune-boundary backup left the cut short of maxLen.
func (s *Sanitizer) truncate(m string) string {
	if s.maxLen <= 0 || len(m) <= s.maxLen {
		return m
	}
	if strings.HasSuffix(m, truncatedTag) && len(m)-len(truncatedTag) <= s.maxLen {
		return m
	}
	return cutText(m, s.maxLen)
}

// cutText cuts m, which is longer than n bytes, to n bytes at a rune boundary,
// drops the token the cut falls inside, if any, and appends the marker.
func cutText(m string, n int) string {
	cut := n
	for cut > 0 && !utf8.RuneStart(m[cut]) {
		cut--
	}
	if tokenByte(m[cut]) {
		for cut > 0 && tokenByte(m[cut-1]) {
			cut--
		}
	}
	return m[:cut] + truncatedTag
}

// onePass applies the rules once, strips control characters, and truncates.
// The rules do not see the truncation marker: a value that runs to the end of
// the text would take it along, and the reader would not know of the cut.
func (s *Sanitizer) onePass(message string) string {
	result, truncated := strings.CutSuffix(message, truncatedTag)
	for _, rule := range s.rules {
		result = s.applyRule(result, rule)
	}
	result = stripNonPrintable(result)
	if truncated {
		result += truncatedTag
	}
	return s.truncate(result)
}

// applyRule replaces rule's matches in message. A rule with no Filter and no
// allowlist gating is a plain ReplaceAllString; otherwise matches are walked
// one by one and each is kept or replaced on its own merits.
func (s *Sanitizer) applyRule(message string, rule Rule) string {
	gated := rule.Category == CategoryEntropy && len(s.allowlist) > 0
	tag := rule.tag()
	if !gated && rule.Filter == nil {
		return rule.Pattern.ReplaceAllString(message, tag)
	}
	matches := rule.Pattern.FindAllStringSubmatchIndex(message, -1)
	if len(matches) == 0 {
		return message
	}
	// The allowlist is indexed ONCE per rule application. Scanning it again for
	// every match would make a message with many entropy matches quadratic.
	var allow allowIndex
	if gated {
		allow = s.indexAllowlist(message)
	}
	out := make([]byte, 0, len(message))
	lastEnd := 0
	for _, m := range matches {
		if gated && allow.exempts(m[0], m[1]) {
			continue
		}
		if rule.Filter != nil && !rule.Filter(message[m[0]:m[1]]) {
			continue
		}
		out = append(out, message[lastEnd:m[0]]...)
		out = rule.Pattern.ExpandString(out, tag, message, m)
		lastEnd = m[1]
	}
	out = append(out, message[lastEnd:]...)
	return string(out)
}

// allowIndex answers "is this span exempt?" for every entropy match of one
// rule application from a single scan of the allowlist patterns.
type allowIndex struct {
	ends   []int // every allowlist match end, sorted
	starts []int // every allowlist match start, sorted
	maxEnd []int // maxEnd[i] = max end over starts[0..i]
}

// indexAllowlist runs every allowlist pattern over message once and builds
// the index. Cost is one FindAllStringIndex per pattern, independent of how
// many entropy matches will consult it.
func (s *Sanitizer) indexAllowlist(message string) allowIndex {
	type span struct{ start, end int }
	var spans []span
	for _, allow := range s.allowlist {
		for _, loc := range allow.FindAllStringIndex(message, -1) {
			spans = append(spans, span{loc[0], loc[1]})
		}
	}
	if len(spans) == 0 {
		return allowIndex{}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	idx := allowIndex{
		ends:   make([]int, len(spans)),
		starts: make([]int, len(spans)),
		maxEnd: make([]int, len(spans)),
	}
	for i, sp := range spans {
		idx.ends[i] = sp.end
		idx.starts[i] = sp.start
		if i == 0 || sp.end > idx.maxEnd[i-1] {
			idx.maxEnd[i] = sp.end
		} else {
			idx.maxEnd[i] = idx.maxEnd[i-1]
		}
	}
	sort.Ints(idx.ends)
	return idx
}

// exempts reports whether the match [start, end) is spared: an allowlist
// match ends exactly at start, or one contains the whole span.
func (a allowIndex) exempts(start, end int) bool {
	if len(a.ends) == 0 {
		return false
	}
	if i := sort.SearchInts(a.ends, start); i < len(a.ends) && a.ends[i] == start {
		return true
	}
	// Containment: some span with span.start <= start has span.end >= end.
	// starts is sorted, so the candidates are a prefix, and maxEnd over that
	// prefix answers the question in one lookup.
	i := sort.SearchInts(a.starts, start+1) - 1 // last span starting at or before start
	return i >= 0 && a.maxEnd[i] >= end
}

// stripNonPrintable replaces C0/C1-range control characters, DEL, and bytes
// that are not valid UTF-8 with a tag, preserving all other UTF-8. This is the
// final CWE-117 backstop: no control character a rule missed reaches the sink.
// It does not touch printable-range Unicode that some viewers treat specially,
// such as the line separators U+2028/U+2029 or the bidirectional overrides.
//
// The C1 range (U+0080–U+009F) is included because it carries real terminal
// control — most notably U+009B, the single-character CSI, which some terminals
// treat exactly as the two-byte ESC-[ sequence the ansi rule strips.
//
// Invalid UTF-8 is handled explicitly rather than left to range's implicit
// U+FFFD substitution, so a raw injection byte is reported as redacted instead
// of silently becoming a replacement character.
func stripNonPrintable(s string) string {
	var b strings.Builder
	changed := false
	for i, r := range s {
		if r == utf8.RuneError {
			// range yields RuneError both for a real U+FFFD and for an invalid
			// byte; width 1 distinguishes the invalid byte.
			if _, w := utf8.DecodeRuneInString(s[i:]); w == 1 {
				b.WriteString("[REDACTED:invalid_utf8]")
				changed = true
				continue
			}
		}
		if r < 32 || r == 127 || (r >= 0x80 && r <= 0x9f) {
			b.WriteString("[REDACTED:control_char]")
			changed = true
			continue
		}
		b.WriteRune(r)
	}
	if !changed {
		return s
	}
	return b.String()
}

// ── Credential field grammar ────────────────────────────────────────────────

// ansiSeq is one terminal colour code. A colouring logger puts them around the
// key and the separator, and the rule that removes them runs after the
// credential rules, on what those left.
const ansiSeq = `\x1b\[[0-9;]*[a-zA-Z]`

// credGap is whitespace and colour codes, in any order.
const credGap = `(?:\s|` + ansiSeq + `)*`

// credSep is what may stand between a credential key and its value: an
// optional closer on the key — a double quote (plain or JSON-escaped), a
// single quote, or the "]" of a bracketed form key such as user[password],
// plain or URL-encoded as "%5D" — then "=", ":", "=>" or the URL-encoded
// "%3D"/"%3A", with whitespace on either side, and colour codes anywhere.
const credSep = `(?:` + ansiSeq + `)*(?:\\?"|'|\]|%5[dD])?` + credGap + `(?:=>|[=:]|%3[dDaA])` + credGap //nolint:gosec // G101: a regex naming credential KEYS, not a credential

// quotedValue is a quoted literal, consumed whole: a JSON-escaped one (\"...\")
// first, then a plain double- or single-quoted one. The JSON-escaped form stops
// at the first \" so that one value in an escaped JSON document does not swallow
// every field after it.
//
// A quote that is not closed runs to the end of the text: the value was cut off.
// It is also what keeps the rules linear. If the alternative failed there
// instead, each key with an open quote would cost a scan to the end.
const quotedValue = `\\"(?:[^"\\]|\\[^"])*(?:\\"|\\?$)|"(?:[^"\\]|(?s:\\.))*(?:"|\\?$)|'[^']*(?:'|$)`

// bracketedValue is a list, as fmt prints a slice ([a b]) and JSON an array
// (["a", "b"]), to the first "]", or to the end of the text without one.
const bracketedValue = `\[[^\]]*(?:\]|$)`

// credValue is the value part. The alternation is ordered so a quoted literal or
// a list is consumed whole before falling back to a run of non-whitespace,
// which stops at the first space and would leave ` 2"` behind from
// password="hunter 2".
const credValue = `(?:` + quotedValue + `|` + bracketedValue + `\S*|\S+)` //nolint:gosec // G101: a regex naming credential KEYS, not a credential

// pluralValue is credValue for a plural key, where a bare number is a count
// and is left alone ("tokens: 512"). Digits that lead into a letter are not a
// number.
const pluralValue = `(?:` + quotedValue + `|` + bracketedValue + `\S*|(?:[^\s0-9]|[0-9][0-9.,/+-]*[a-z_])\S*)`

// jsonLiteral is a quoted key with null, true or false for a value. Unlike
// credValue it stops at the punctuation after the literal: compact JSON has no
// space there, and the fields that follow would go too. A value that only starts
// like a literal is taken whole.
const (
	literalStart = `\\?"` + credGap + `:` + credGap + `(?:null|true|false)`
	jsonLiteral  = literalStart + `(?:[^\s,}\]]\S*)?`
)

// credRe builds the matcher for one key=value credential field. names is a
// regex fragment for the key name(s), plurals one for their plural forms, or "";
// both are applied case-insensitively.
//
// A key is deliberately NOT anchored at a word boundary in general, because
// the common spellings glue a qualifier on with an underscore (client_secret,
// access_token, DB_PASSWORD) and "_" is a word character. The short names
// that would otherwise fire inside ordinary words (pass, pwd, key, bearer)
// carry their own wordStart guard.
func credRe(names, plurals string) *regexp.Regexp {
	expr := names + `(?:` + jsonLiteral + `|` + credSep + credValue + `)`
	if plurals != "" {
		expr += `|` + plurals + `(?:` + jsonLiteral + `|` + credSep + pluralValue + `)`
	}
	return regexp.MustCompile(`(?i)(?:` + expr + `)`)
}

// wordStart is where a guarded name may begin. A colour code ends in a letter,
// so there is no word boundary after one.
const wordStart = `(?:\b|_|` + ansiSeq + `)`

// Key-name alternations for the key=value tier. Longest spelling first so
// the tag says what was matched, though the overall match would be found
// either way.
const (
	passwordNames = `(?:password|passwd|passphrase|passcode|` + wordStart + `pass|` + wordStart + `pwd)`
	secretNames   = `(?:secret(?:[_-]?access)?(?:[_-]?key)?|` + wordStart + `(?:private|signing|encryption)[_-]?key|credentials?)` //nolint:gosec // G101: a regex naming credential KEYS, not a credential
	tokenNames    = `(?:token|` + wordStart + `bearer)`                                                                            //nolint:gosec // G101: a regex naming credential KEYS, not a credential
	apiKeyNames   = wordStart + `api[_-]?key`                                                                                      //nolint:gosec // G101: a regex naming credential KEYS, not a credential
	authNames     = `auth`

	passwordPlurals = `(?:passwords|passphrases|passcodes)`
	secretPlurals   = `(?:secrets|secret(?:[_-]?access)?[_-]?keys|` + wordStart + `(?:private|signing|encryption)[_-]?keys)` //nolint:gosec // G101: a regex naming credential KEYS, not a credential
	tokenPlurals    = `tokens`
	apiKeyPlurals   = wordStart + `api[_-]?keys` //nolint:gosec // G101: a regex naming credential KEYS, not a credential

	// nameSuffix is what may follow a name and leave it a credential. It is a
	// list, because most words after one make it something else:
	// password_length, secret_name, token_type.
	nameSuffix = `(?:[_-]?confirm(?:ation)?|[_-](?:new|old|prod|production|staging|dev))?`
	// numberedPasswords is not for "pass": "pass2:" is a compiler's.
	numberedPasswords = `(?:password|passwd|passphrase)[_-]?[0-9]{1,2}`

	// The two header rules below have value patterns of their own.
	authorizationNames = wordStart + `(?:proxy[_-])?authorization`
	cookieNames        = wordStart + `(?:set[_-])?cookies?`

	// cookiePair is one name=value. net/http quotes a value that has a space or a
	// comma in it. What follows the closing quote is taken along.
	cookiePair = `(?:[^\s;="]+=\\?"[^";]*"[^\s;]*|[^\s;]+)`

	// literalCookie is [jsonLiteral] for a value that can go on after a space:
	// "true" may only be how the name of the first cookie begins.
	literalCookie = literalStart + `(?:[^\s;,}\]="]*=\\?"[^";]*"[^\s;]*|[^\s;,}\]][^\s;]*)?(?:;\s*` + cookiePair + `)*`

	// authParam is one name=value of an Authorization scheme that has several,
	// such as Digest.
	authParam = `[a-z0-9_*-]+[ \t]*=[ \t]*(?:"(?:[^"\\]|(?s:\\.))*(?:"|\\?$)|[^\s,"]*)`

	// literalAuth is the same for Authorization, where "true" may be how the scheme
	// begins.
	literalAuth = literalStart + `(?:[a-z0-9_-]*\s+` + authParam + `(?:\s*,\s*` + authParam + `)*\S*` +
		`|[a-z0-9_-]*\s+\S+|[^\s,}\]]\S*)?`
)

// queryValue is the value of a URL query parameter. A backslash belongs to it
// unless it starts \u0026 or an escaped quote; the nested part spells out "not
// u0026", for which RE2 has no shorter form.
const queryValue = `(?:[^\s&#"'\\]|\\(?:[^\s&#"'u]|u(?:[^\s&#"'0]|0(?:[^\s&#"'0]|0(?:[^\s&#"'2]|2[^\s&#"'6])))))+`

// ── Generic default rules (provider-agnostic) ────────────────────────────────

var (
	// Tier 0: a PEM private-key block, header through footer, as one match.
	// This must run before the CRLF rule, which would break up the block and
	// leave only its header line to match. A block without a footer was
	// cut off, and takes the rest of the text. That also keeps the rule linear:
	// a header is never searched past for a footer that is not there.
	// PGP's armour adds the word BLOCK.
	pemKeyRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)`)

	// Tier 1: header and URL forms. The Authorization value is "<scheme>
	// <credential>", so both words are consumed, or "<scheme> name=value, ..."
	// (Digest, AWS4-HMAC-SHA256), which is consumed to its last parameter. A
	// bracketed value is consumed to its closing bracket: that is how fmt prints
	// an http.Header (map[Authorization:[Bearer x]]) and how JSON encodes one
	// (["Bearer x"]).
	authorizationRe = regexp.MustCompile(`(?i)` + authorizationNames + `(?:` + literalAuth + `|` + credSep +
		`(?:` + quotedValue + `|` + bracketedValue +
		`|[a-z0-9_-]+\s+` + authParam + `(?:\s*,\s*` + authParam + `)*\S*` +
		`|(?:[a-z0-9_-]+\s+)?\S+))`)
	cookieRe = regexp.MustCompile(`(?i)` + cookieNames + `(?:` + literalCookie + `|` + credSep +
		`(?:` + quotedValue + `|` + bracketedValue + `\S*|` + cookiePair + `(?:;\s*` + cookiePair + `)*))`)
	// userinfo password: scheme://user:PASSWORD@host. Group 1 (scheme, user
	// and the colon) is re-emitted by the tag so the URL stays readable. The
	// password goes to the last "@" of the authority, since one in the password
	// may be unescaped, but not across a quote that ends a JSON string: that "@"
	// is another field's.
	urlPasswordRe = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.-]*://[^\s/?#@:]*:)(?:(?:[^\s/?#"]|"[^\s/?#,:}\]])+"?|")@`)
	// Query parameters that carry a credential; "code" is an OAuth
	// authorization code, "key" a bare API key, "sig"/"signature" a signed
	// URL's proof. Group 1 (separator and name) is re-emitted. encoding/json
	// writes "&" as \u0026 and HTML as &amp;, so these separate too.
	urlQueryRe = regexp.MustCompile(`(?i)((?:[?&]|\\u0026|&amp;)(?:code|token|access_token|id_token|refresh_token|` +
		`client_secret|secret|password|passwd|pwd|api_key|apikey|key|sig|signature|` +
		`x-amz-signature|x-amz-security-token|auth|authorization)=)` + queryValue)

	// Tier 1: key=value credential fields (high confidence). Built by credRe
	// so the quoting rules stay identical across all of them.
	passwordRe    = credRe(`(?:`+passwordNames+nameSuffix+`|`+numberedPasswords+`)`, passwordPlurals)
	secretFieldRe = credRe(secretNames+nameSuffix, secretPlurals)
	tokenFieldRe  = credRe(tokenNames+nameSuffix, tokenPlurals)
	apiKeyRe      = credRe(apiKeyNames+nameSuffix, apiKeyPlurals)
	authFieldRe   = credRe(authNames, "")

	// Tier 1: standard token formats with no vendor. A JWT is three
	// base64url segments, the first two of which are JSON objects and so
	// start with "eyJ". A bare "Bearer <token>" outside an Authorization
	// header needs 20+ token characters so "Bearer authentication" in prose
	// is left alone.
	jwtRe    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	bearerRe = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}`)

	// Tier 2: injection neutralization (CWE-117).
	crlfRe     = regexp.MustCompile(`[\r\n]+`)
	ansiRe     = regexp.MustCompile(ansiSeq)
	shellVarRe = regexp.MustCompile(`\$\{[^}]*\}`)
	shellCmdRe = regexp.MustCompile(`\$\([^)]*\)`)

	// Tier 3: high-entropy heuristic (lowest confidence, allowlist-gated).
	// The base64 class admits the base64url alphabet and does not require "="
	// padding — JWT segments, base64url tokens and most modern API keys are
	// unpadded — so [looksLikeBase64Secret] screens out false positives. Hex
	// requires 40+ chars to spare UUIDs (32 hex) and short container IDs, and
	// accepts a 0x prefix explicitly, because \b does not fall between "x" and
	// a hex digit.
	base64Re = regexp.MustCompile(`[A-Za-z0-9+/_-]{40,}={0,2}`)
	hexRe    = regexp.MustCompile(`\b(?:0[xX])?[0-9a-fA-F]{40,}\b`)
)

// looksLikeBase64Secret is the [Rule.Filter] for the base64 entropy rule. A
// padded run is redacted unconditionally. An unpadded run must contain a digit,
// an upper-case and a lower-case letter: random base64 of 40 characters fails
// that with probability around 1e-3 (the digit is the scarce class), while
// likely false positives — file paths, module paths, long snake_case or
// CamelCase identifiers, separator lines of dashes — seldom satisfy all three.
func looksLikeBase64Secret(m string) bool {
	if strings.HasSuffix(m, "=") {
		return true
	}
	var digit, upper, lower bool
	for i := 0; i < len(m); i++ {
		switch c := m[i]; {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		}
		if digit && upper && lower {
			return true
		}
	}
	return false
}

// DefaultRules returns the provider-agnostic rule set: PEM private-key
// blocks, Authorization and Cookie headers, URL userinfo and query
// credentials, key=value credential fields, JWTs and bare Bearer tokens,
// CWE-117 injection neutralization, and high-entropy heuristics. Named
// third-party token formats are NOT included — add [CommonProviderRules]
// when your log stream carries them.
func DefaultRules() []Rule {
	return []Rule{
		{Name: "pem_private_key", Category: CategorySecret, Pattern: pemKeyRe},

		{Name: "authorization_header", Category: CategorySecret, Pattern: authorizationRe},
		{Name: "cookie_header", Category: CategorySecret, Pattern: cookieRe},
		{Name: "url_password", Category: CategorySecret, Pattern: urlPasswordRe, Tag: "${1}[REDACTED:url_password]@"},

		{Name: "password_field", Category: CategorySecret, Pattern: passwordRe},
		{Name: "secret_field", Category: CategorySecret, Pattern: secretFieldRe},
		{Name: "token_field", Category: CategorySecret, Pattern: tokenFieldRe},
		{Name: "api_key_field", Category: CategorySecret, Pattern: apiKeyRe},
		{Name: "auth_field", Category: CategorySecret, Pattern: authFieldRe},
		{Name: "url_query_credential", Category: CategorySecret, Pattern: urlQueryRe, Tag: "${1}[REDACTED:url_query_credential]"},

		{Name: "jwt", Category: CategorySecret, Pattern: jwtRe},
		{Name: "bearer_token", Category: CategorySecret, Pattern: bearerRe},

		{Name: "crlf_injection", Category: CategoryInjection, Pattern: crlfRe},
		{Name: "ansi_escape", Category: CategoryInjection, Pattern: ansiRe},
		{Name: "shell_variable", Category: CategoryInjection, Pattern: shellVarRe},
		{Name: "shell_command", Category: CategoryInjection, Pattern: shellCmdRe},

		{Name: "base64_secret", Category: CategoryEntropy, Pattern: base64Re, Filter: looksLikeBase64Secret},
		{Name: "hex_secret", Category: CategoryEntropy, Pattern: hexRe},
	}
}

var (
	ghpRe       = regexp.MustCompile(`ghp_[a-zA-Z0-9]{36}`)
	ghoRe       = regexp.MustCompile(`gho_[a-zA-Z0-9]{36}`)
	ghuRe       = regexp.MustCompile(`ghu_[a-zA-Z0-9]{36}`)
	ghsRe       = regexp.MustCompile(`ghs_[a-zA-Z0-9]{36}`)
	ghrRe       = regexp.MustCompile(`ghr_[a-zA-Z0-9]{36}`)
	githubPatRe = regexp.MustCompile(`github_pat_[a-zA-Z0-9_]{22,}`)
	gitlabPatRe = regexp.MustCompile(`glpat-[a-zA-Z0-9_-]{20,}`)
	openAIRe    = regexp.MustCompile(`\bsk-(?:[a-z]+-)*[a-zA-Z0-9_-]{20,}`)
	awsKeyIDRe  = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	// The secret half of an AWS key pair, keyed by its conventional name. The
	// generic secret_field rule catches the same text when both sets are in
	// use; this one is for a rule set assembled without DefaultRules.
	awsSecretRe = regexp.MustCompile(`(?i)(?:aws[_-]?)?secret[_-]?access[_-]?key` + credSep + `(?:\\?"|')?[A-Za-z0-9/+]{40}`)
	slackRe     = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)
)

// CommonProviderRules returns rules for well-known third-party token formats
// (GitHub classic and fine-grained PATs, GitLab PATs, OpenAI-style "sk-"
// keys, AWS access-key IDs and secret keys, Slack). They are OFF by default —
// the shapes are specific enough to false-negative on unrelated vendors and
// to grow stale, so opting in is a deliberate choice:
//
//	rules := append(redact.CommonProviderRules(), redact.DefaultRules()...)
//	s := redact.NewSanitizer(rules, redact.WithAllowlist(redact.DefaultAllowlist()))
//
// Put them FIRST: the default base64 heuristic catches many of these tokens
// too, and the one that gets there first decides whether the tag names the
// provider or says "base64_secret".
//
// The set is intentionally limited to a few ubiquitous formats; it is not a
// comprehensive secret scanner and makes no attempt to be one. PEM
// private-key blocks are vendor-neutral and live in [DefaultRules].
func CommonProviderRules() []Rule {
	return []Rule{
		{Name: "github_pat", Category: CategorySecret, Pattern: ghpRe},
		{Name: "github_oauth", Category: CategorySecret, Pattern: ghoRe},
		{Name: "github_user", Category: CategorySecret, Pattern: ghuRe},
		{Name: "github_server", Category: CategorySecret, Pattern: ghsRe},
		{Name: "github_refresh", Category: CategorySecret, Pattern: ghrRe},
		{Name: "github_fine_grained_pat", Category: CategorySecret, Pattern: githubPatRe},
		{Name: "gitlab_pat", Category: CategorySecret, Pattern: gitlabPatRe},
		{Name: "openai_key", Category: CategorySecret, Pattern: openAIRe},
		{Name: "aws_access_key_id", Category: CategorySecret, Pattern: awsKeyIDRe},
		{Name: "aws_secret_access_key", Category: CategorySecret, Pattern: awsSecretRe},
		{Name: "slack_token", Category: CategorySecret, Pattern: slackRe},
	}
}

// DefaultAllowlist returns patterns for legitimate high-entropy strings that
// entropy rules should NOT redact: values labelled commit, container_id,
// build_id, request_id, trace_id, span_id or fingerprint. The patterns match
// the label, not the value, so they exempt only a value that directly follows
// one. A content digest such as "sha256:<64 hex>" is not exempt; add a pattern
// for it with [WithAllowlist] if your logs carry them.
func DefaultAllowlist() []*regexp.Regexp {
	return []*regexp.Regexp{
		regexp.MustCompile(`(?i)commit[=:\s]+`),
		regexp.MustCompile(`(?i)container_id[=:\s]+`),
		regexp.MustCompile(`(?i)build_id[=:\s]+`),
		regexp.MustCompile(`(?i)request_id[=:\s]+`),
		regexp.MustCompile(`(?i)trace_id[=:\s]+`),
		regexp.MustCompile(`(?i)span_id[=:\s]+`),
		regexp.MustCompile(`(?i)fingerprint[=:\s]+`),
	}
}

// NewDefaultSanitizer builds a Sanitizer with [DefaultRules] and
// [DefaultAllowlist] — the recommended general-purpose configuration. Add
// [CommonProviderRules] to the rule set when named token formats apply.
func NewDefaultSanitizer() *Sanitizer {
	return NewSanitizer(DefaultRules(), WithAllowlist(DefaultAllowlist()))
}

// NewStrictSanitizer builds a Sanitizer with the default rules and NO
// allowlist: every entropy match is redacted, at the cost of false positives
// on legitimate hashes.
func NewStrictSanitizer() *Sanitizer {
	return NewSanitizer(DefaultRules())
}

// InjectionOnlyRules returns just the CWE-117 injection rules, for callers
// who handle secret redaction themselves but still want log-injection
// neutralization. WARNING: this redacts NO secrets — do not use it as a
// secret backstop.
func InjectionOnlyRules() []Rule {
	var out []Rule
	for _, r := range DefaultRules() {
		if r.Category == CategoryInjection {
			out = append(out, r)
		}
	}
	return out
}

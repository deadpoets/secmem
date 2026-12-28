package redact

import (
	"context"
	"encoding"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Handler wraps an [slog.Handler] and runs every record through a
// [Sanitizer] before forwarding. It is the automatic, whole-logger form of
// redaction: install it once and every log line is scrubbed, so a stray
// secret in a format string or an error value is masked at the boundary
// instead of hitting the sink.
//
// Two independent mechanisms apply to each attribute:
//
//   - KEY-based: an attribute whose key is credential-shaped (see
//     [DefaultSensitiveKeys]) has its value replaced wholesale with
//     "[REDACTED:key]", whatever the value's kind — string, []byte, number,
//     group, LogValuer, Any. A group whose own name is sensitive is replaced
//     as a whole; so is everything beneath a [Handler.WithGroup] name that
//     is. The key is compared case-insensitively, as a whole and as
//     components split on every character that is not a letter or a digit
//     ("_", "-", ".", "/", ":", space, brackets, any other punctuation), on
//     digit runs and on CamelCase boundaries, so "DB_PASSWORD",
//     "db.password", "user[password]", "accessToken" and "x-api-key" all
//     match; a multi-component entry such as "api_key"
//     matches the same components across an enclosing group ("api" group,
//     "key" key). A sensitive LogValuer is not resolved. One exception: under
//     a default key in the plural, such as "tokens", a number or a bool is
//     taken for a count or a flag and is kept ("total_tokens", 512). Groups
//     nested more than 16 deep, which a LogValuer that returns itself would
//     make without end, are replaced by "[REDACTED:depth]". Extend the set with
//     [WithSensitiveKeys]; drop the defaults with
//     [WithoutDefaultSensitiveKeys].
//
//   - VALUE-based: the message and every string-shaped value go through the
//     Sanitizer. A [slog.KindAny] value is rendered to text first, in a
//     %+v-like form, by a reflection walk that applies the key set to struct
//     field names and map keys along the way and treats bytes as text
//     ([]byte, a defined byte-slice type with no method of its own, and a
//     byte array alike), or, if they are not valid UTF-8, as one
//     "[REDACTED:binary]", because a raw key would otherwise show every byte of
//     it that happens to be printable; the sanitized rendering is then emitted as ONE
//     STRING attribute. The structured shape of an Any value is therefore
//     lost at the sink — a JSON handler writes a string where it would
//     otherwise write an object or an array, and a []byte is written as text
//     rather than base64. That trade is deliberate: a struct or map passed
//     through untouched would carry its secrets straight to the sink in both
//     text and JSON output.
//
//     The walk follows the pointers it can Interface() at every depth,
//     which is more than fmt does (fmt prints a nested pointer as an
//     address), because a secret two structs down is still a secret. Where
//     it can call them it honours a value's own rendering methods: first
//     [slog.LogValuer] (resolved, at any depth, as slog resolves one at the
//     attribute level), because it is the form the type chose for logs; then
//     the ones fmt's %v does — [fmt.Formatter], error, [fmt.Stringer] —
//     then [encoding.TextMarshaler], [encoding/json.Marshaler] (its JSON text,
//     as text) and [fmt.GoStringer]. So a type that hides its value in
//     MarshalJSON only, and shows it in String, is shown, as a text handler
//     would show it: give such a type a LogValue. A method declared on the pointer is called for a
//     value held directly too. A value with any of these methods is never
//     walked, even when the method fails: a MarshalText, LogValue or
//     MarshalJSON that panics leaves "[REDACTED:panic]", a MarshalText or
//     MarshalJSON that returns an error leaves "[REDACTED:marshal_error]",
//     and a Format, Error, String or GoString that panics leaves fmt's own
//     "%!v(PANIC=…)" marker, which is then sanitized like any other text.
//     Only a struct with none of these is walked, and then EVERY field is
//     printed, as %+v prints it: unexported fields and fields tagged
//     `json:"-"` included, because struct tags are not consulted. It cannot
//     call methods on a value reached through an UNEXPORTED field, and there
//     it differs from fmt: a pointer is printed as "<ptr>" and not followed
//     (fmt prints its address), and a value whose type has any such method
//     is replaced by "[REDACTED:unexported]" (fmt would print its fields).
//     A type that redacts itself in print — secmem's SecureBuffer, Secret
//     and ArenaSlot among them — is therefore never taken apart field by
//     field, whichever way it was reached, and neither is anything behind
//     an unexported pointer. A defined type over such a struct ("type mine
//     secmem.SecureBuffer") has none of its methods and is walked like any
//     other struct; for secmem's types that shows "<ptr>", because they hold
//     their state behind an unexported pointer. The rendered text is cut at
//     64 KiB, as [WithMaxLen] describes. The work has no such limit: a single
//     value or map key is formatted in full before it is cut, so a map with many
//     large struct keys is slow and allocates a lot.
//
// Same honesty caveat as the package: this reduces blast radius, it does not
// guarantee no secret ever escapes. What it does not catch: a secret in an
// attribute KEY or a group name, which are forwarded as they are; a credential
// split across two attributes ("k", "password=", "v", "hunter2" — neither key
// is sensitive and neither value is credential-shaped on its own); a secret
// under an innocent key with no recognizable shape; whatever the inner
// handler's own ReplaceAttr adds after this handler is done. Prefer
// [github.com/deadpoets/secmem.Secret] for values you hold; use Handler as the
// backstop.
type Handler struct {
	inner     slog.Handler
	sanitizer *Sanitizer
	keys      *keySet
	// path holds the split, lower-cased components of every open WithGroup
	// name, outermost first; redactAll is set once any of them was sensitive.
	path      []string
	redactAll bool
}

// HandlerOption configures a [Handler].
type HandlerOption func(*handlerConfig)

type handlerConfig struct {
	keys       []string
	noDefaults bool
}

// WithSensitiveKeys adds keys to the set whose values [Handler] redacts
// wholesale. Each entry is matched like the defaults: case-insensitively, as
// a whole key or as a run of punctuation-separated (or CamelCase) components.
func WithSensitiveKeys(keys ...string) HandlerOption {
	return func(c *handlerConfig) { c.keys = append(c.keys, keys...) }
}

// WithoutDefaultSensitiveKeys drops [DefaultSensitiveKeys] so that only keys
// added with [WithSensitiveKeys] are redacted by key. Value-based
// sanitization is unaffected. Adding the default keys back with
// WithSensitiveKeys is not the same as keeping them: numbers and bools under the
// plurals, such as "total_tokens", are then redacted too.
func WithoutDefaultSensitiveKeys() HandlerOption {
	return func(c *handlerConfig) { c.noDefaults = true }
}

// keyTag replaces the value of an attribute whose key is sensitive.
const keyTag = "[REDACTED:key]"

// DefaultSensitiveKeys returns the attribute keys whose values [Handler]
// redacts by default. Each is matched as a whole key or as a component of
// one, so "password" also covers "db_password", "user.password" and
// "adminPassword"; "api_key" covers "x-api-key" and "OPENAI_API_KEY". Under the
// plurals, other than "cookies" and "credentials", numbers and bools are kept.
// They are not kept under a key given to [WithSensitiveKeys].
func DefaultSensitiveKeys() []string {
	return []string{
		"password", "passwd", "pwd", "pass", "passphrase", "passcode",
		"secret", "secret_key", "client_secret", "api_secret",
		"token", "access_token", "refresh_token", "id_token", "session_token", "jwt",
		"api_key", "apikey", "x_api_key",
		"authorization", "auth", "bearer",
		"cookie", "cookies", "set_cookie", "session",
		"private_key", "privatekey", "signing_key", "signingkey", "secret_access_key",
		"secretkey", "secretaccess", "secretaccesskey",
		"encryption_key", "encryptionkey",
		"credential", "credentials",
		// Names joined in lower case, which the split into components does
		// not take apart.
		"dbpassword", "userpassword", "clientsecret", "apisecret",
		"accesstoken", "refreshtoken", "idtoken", "sessiontoken", "authtoken", "apitoken",
		"sessionid", "sessionkey",
		// Plurals; pluralKey tells them from the rest.
		"passwords", "passphrases", "passcodes", "secrets", "tokens",
		"api_keys", "apikeys", "private_keys", "privatekeys", "signing_keys", "signingkeys",
		"encryption_keys", "encryptionkeys", "secretkeys", "secretaccesskeys",
	}
}

// pluralKey reports whether name, one of the default keys, is a plural under
// which a number is a count. "cookies" and "credentials" are not: they have
// always covered every value.
func pluralKey(name string) bool {
	return strings.HasSuffix(name, "s") && name != "pass" && name != "secretaccess" &&
		name != "cookies" && name != "credentials"
}

// NewHandler wraps inner so all output is sanitized by s. A nil inner discards
// output; a nil s uses [NewDefaultSanitizer]. opts adjust the sensitive key
// set; a nil option is ignored.
func NewHandler(inner slog.Handler, s *Sanitizer, opts ...HandlerOption) *Handler {
	if inner == nil {
		inner = discardHandler{}
	}
	if s == nil {
		s = NewDefaultSanitizer()
	}
	var cfg handlerConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	keys := &keySet{}
	if !cfg.noDefaults {
		for _, name := range DefaultSensitiveKeys() {
			keys.add(name, pluralKey(name))
		}
	}
	for _, name := range cfg.keys {
		keys.add(name, false)
	}
	return &Handler{inner: inner, sanitizer: s, keys: keys}
}

// Enabled delegates to the inner handler.
func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

// Handle sanitizes the record's message and inline attributes and forwards to
// the inner handler. WithAttrs attributes are NOT re-added here — they were
// handed to the inner handler when WithAttrs was called, which is what keeps
// them outside any group opened afterwards.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, h.sanitizer.Sanitize(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(h.sanitizeAttr(h.path, h.redactAll, a, 0))
		return true
	})
	return h.inner.Handle(ctx, clean)
}

// WithAttrs pre-sanitizes attrs once, so repeated records do not re-scan them,
// and hands them straight to the inner handler, which keeps each one at the
// group nesting it was added at: in
//
//	log.With("req", id).WithGroup("db").Info("query", "table", t)
//
// "req" stays outside the "db" group.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	// Holding attrs locally and re-adding them to every record would misfile
	// them into any group opened later: slog's contract is positional, but a
	// record attribute is emitted by the inner handler at whatever nesting it
	// has reached by then, so the example above would produce
	// {"db":{"req":...,"table":...}} instead of {"req":...,"db":{"table":...}}.
	// Delegating to inner.WithAttrs pins each attribute where it was added.
	sanitized := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		sanitized[i] = h.sanitizeAttr(h.path, h.redactAll, a, 0)
	}
	return &Handler{
		inner:     h.inner.WithAttrs(sanitized),
		sanitizer: h.sanitizer,
		keys:      h.keys,
		path:      h.path,
		redactAll: h.redactAll,
	}
}

// WithGroup opens a group on the inner handler. The group name becomes part
// of the key path used for key-based redaction: a sensitive name redacts
// every attribute beneath it, and a multi-component entry may match across
// the group name and an attribute key.
func (h *Handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	comps := splitKey(name)
	path := appendPath(h.path, comps)
	return &Handler{
		inner:     h.inner.WithGroup(name),
		sanitizer: h.sanitizer,
		keys:      h.keys,
		path:      path,
		redactAll: h.redactAll || h.keys.match(path, len(comps), false),
	}
}

// maxGroupDepth bounds the nesting of group attributes. Without it a LogValuer
// that resolves to a group containing itself would recurse until the stack or
// the memory ran out. What lies deeper is replaced, never forwarded unsanitized.
const maxGroupDepth = 16

// depthTag replaces a group nested deeper than maxGroupDepth.
const depthTag = "[REDACTED:depth]"

// sanitizeAttr sanitizes one attribute recursively. path is the key path of
// the enclosing groups; redactAll means an enclosing group was sensitive; depth
// counts the group attributes around this one.
//
// The key is checked first, whatever the value: a sensitive key replaces the
// entire value, including a group (as a whole) and a LogValuer (unresolved).
// Otherwise string values are scrubbed directly; groups are scrubbed
// element-wise with the group name added to the path; an error value is
// scrubbed via its Error() string; a [slog.LogValuer] is resolved first so a
// lazily-built string is still caught; any other Any value is rendered by
// [Handler.render] and scrubbed as text. Numeric, bool, time, and duration
// values pass through untouched.
func (h *Handler) sanitizeAttr(path []string, redactAll bool, a slog.Attr, depth int) slog.Attr {
	comps := splitKey(a.Key)
	full := appendPath(path, comps)
	if redactAll || h.keys.match(full, len(comps), isCountValue(a.Value)) {
		return slog.Attr{Key: a.Key, Value: slog.StringValue(keyTag)}
	}
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(h.sanitizer.Sanitize(a.Value.String()))
	case slog.KindGroup:
		// An empty key is an inline group: slog flattens its members into
		// the enclosing level, so full == path and the members inherit it.
		if depth >= maxGroupDepth {
			a.Value = slog.StringValue(depthTag)
			return a
		}
		src := a.Value.Group()
		out := make([]slog.Attr, len(src))
		for i, ga := range src {
			out[i] = h.sanitizeAttr(full, false, ga, depth+1)
		}
		a.Value = slog.GroupValue(out...)
	case slog.KindLogValuer:
		return h.sanitizeAttr(path, redactAll, slog.Attr{Key: a.Key, Value: a.Value.Resolve()}, depth)
	case slog.KindAny:
		v := a.Value.Any()
		if v == nil {
			return a
		}
		a.Value = slog.StringValue(h.sanitizer.Sanitize(h.render(v, full)))
	default:
		// Numeric, bool, duration, time — nothing string-shaped to redact.
	}
	return a
}

// appendPath returns path + comps in a fresh slice, so a child's extension
// never aliases a sibling's.
func appendPath(path, comps []string) []string {
	if len(comps) == 0 {
		return path
	}
	out := make([]string, 0, len(path)+len(comps))
	out = append(out, path...)
	return append(out, comps...)
}

// ── Any rendering ───────────────────────────────────────────────────────────

// renderCap bounds the text produced for one Any value. Sanitize truncates
// at its own maxLen afterwards; the cap only keeps a huge value from being
// rendered in full first. Every write of caller data goes through capWriter,
// so a single []byte, String() or MarshalText result larger than the cap is
// cut too, and every loop over members stops once the cap is passed, so the
// names of a great many small members are bounded as well. The overshoot is
// at most one byte of data, one struct field name and a few delimiters, and
// [Handler.render] takes it off again.
const renderCap = 1 << 16

// maxRenderDepth bounds pointer and container nesting, which also breaks
// cycles.
const maxRenderDepth = 8

// unexportedTag replaces a value the walk may not take apart: one reached
// through an unexported field whose type renders itself (see selfRendering).
const unexportedTag = "[REDACTED:unexported]"

// capWriter is the builder behind an io.Writer that keeps one byte past
// renderCap and discards the rest. That byte says that something was cut, and
// whether the cut is inside a token. It reports the full length written so fmt
// never sees an error.
type capWriter struct{ b *strings.Builder }

func (w capWriter) Write(p []byte) (int, error) {
	n := len(p)
	if room := renderCap + 1 - w.b.Len(); room > 0 {
		if len(p) > room {
			p = p[:room]
		}
		w.b.Write(p)
	}
	return n, nil
}

// WriteString is Write for a string, without the conversion.
func (w capWriter) WriteString(s string) (int, error) {
	n := len(s)
	if room := renderCap + 1 - w.b.Len(); room > 0 {
		if len(s) > room {
			s = s[:room]
		}
		w.b.WriteString(s)
	}
	return n, nil
}

// panicTag replaces a value whose own rendering method panicked.
const panicTag = "[REDACTED:panic]"

// marshalErrorTag replaces a value whose MarshalText or MarshalJSON returned
// an error.
const marshalErrorTag = "[REDACTED:marshal_error]"

// callGuarded runs call, which invokes a method of the value rv holds, and
// recovers a panic from it as fmt and slog's own handlers do: a logging call
// must not take the program down because a value's method did. It reports
// whether call returned normally. After a panic it has written the stand-in —
// "<nil>" for a nil pointer, whose value-receiver method panics on the
// dereference, and panicTag otherwise — and the value must not be walked
// instead: its type asked to render itself.
func callGuarded(b *strings.Builder, rv reflect.Value, call func()) (ok bool) {
	defer func() {
		if recover() == nil {
			return
		}
		if rv.Kind() == reflect.Pointer && rv.IsNil() {
			b.WriteString("<nil>")
		} else {
			b.WriteString(panicTag)
		}
	}()
	call()
	return true
}

// selfRenderingTypes are the interfaces through which fmt, slog and the
// encoders let a value control its own textual form. A value implementing
// one has said how it wants to appear — for a secret-holding type, that is
// "[REDACTED]" — and rendering its fields instead would override that.
//
//nolint:gochecknoglobals // fixed interface table, read-only.
var selfRenderingTypes = [...]reflect.Type{
	reflect.TypeFor[fmt.Formatter](),
	reflect.TypeFor[fmt.Stringer](),
	reflect.TypeFor[fmt.GoStringer](),
	reflect.TypeFor[error](),
	reflect.TypeFor[slog.LogValuer](),
	reflect.TypeFor[encoding.TextMarshaler](),
	reflect.TypeFor[json.Marshaler](),
}

// selfRendering reports whether t, or a pointer to it, implements one of
// selfRenderingTypes. Checked at the TYPE level, so it answers for a value the
// walk cannot Interface(): the method set is a property of the type, not of
// how the value was reached.
//
// Pointer-to-t is included because Go promotes value-receiver methods into
// the pointer method set and a field of type T is addressable inside its
// struct, so fmt would find the method on &field; the walk mirrors that.
func selfRendering(t reflect.Type) bool {
	for _, it := range selfRenderingTypes {
		if t.Implements(it) {
			return true
		}
		if t.Kind() != reflect.Pointer && t.Kind() != reflect.Interface && reflect.PointerTo(t).Implements(it) {
			return true
		}
	}
	return false
}

// render produces a %+v-like text form of v with the key set applied to
// struct field names and map keys (as components appended to path), []byte
// treated as text, and a value's own rendering methods honoured (see
// renderByMethod). A result past renderCap is cut there as the Sanitizer cuts a
// message. It is meant for the Sanitizer, not for round-tripping.
func (h *Handler) render(v any, path []string) string {
	var b strings.Builder
	h.renderValue(&b, reflect.ValueOf(v), path, 0)
	if b.Len() > renderCap {
		return cutText(b.String(), renderCap)
	}
	return b.String()
}

func (h *Handler) renderValue(b *strings.Builder, rv reflect.Value, path []string, depth int) {
	if b.Len() > renderCap {
		return
	}
	if !rv.IsValid() {
		b.WriteString("<nil>")
		return
	}
	if depth > maxRenderDepth {
		b.WriteString("...")
		return
	}
	w := capWriter{b}
	if rv.CanInterface() {
		x := rv.Interface()
		if raw, ok := x.([]byte); ok {
			writeBytes(w, raw)
			return
		}
		if h.renderByMethod(b, rv, x, path, depth) {
			return
		}
		// Nothing in the value's own method set, but the type is still
		// self-rendering: the method is declared on the pointer. fmt would
		// print such a value's fields; encoding/json takes its address when
		// it can. Here the method always wins, through the value's address or
		// the address of a copy, so a type that redacts itself is not taken
		// apart for having been held by value.
		if k := rv.Kind(); k != reflect.Pointer && k != reflect.Interface && selfRendering(rv.Type()) {
			var p reflect.Value
			if rv.CanAddr() {
				p = rv.Addr()
			} else {
				p = reflect.New(rv.Type())
				p.Elem().Set(rv)
			}
			if h.renderByMethod(b, p, p.Interface(), path, depth) {
				return
			}
		}
	} else if selfRendering(rv.Type()) {
		// Reached through an unexported field, so none of the methods above
		// can be called — and the type has one, so it must not be taken
		// apart instead. With the "<ptr>" rule below this is what keeps the
		// walk out of a *secmem.SecureBuffer or a secmem.Secret in an
		// unexported field: followed far enough, those lead to slices over
		// guarded, possibly inaccessible memory, which the walk would print or
		// fault on.
		b.WriteString(unexportedTag)
		return
	}
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			b.WriteString("<nil>")
			return
		}
		if rv.Kind() == reflect.Pointer && !rv.CanInterface() {
			// fmt's own rule for a nested pointer, applied to the pointers
			// this walk cannot Interface(): print a marker, do not follow.
			// The pointee's methods cannot be called from here, so a type
			// that would redact itself cannot; and a pointee whose fields are
			// views over guarded memory (the state behind a SecureBuffer)
			// would be taken apart. Exported pointers are still followed,
			// because there the pointee's methods can be honoured and a
			// secret two structs down is still a secret. fmt prints an
			// address here; the marker carries no information at all.
			b.WriteString("<ptr>")
			return
		}
		if rv.Kind() == reflect.Pointer && rv.Elem().Kind() == reflect.Struct {
			b.WriteByte('&')
		}
		h.renderValue(b, rv.Elem(), path, depth+1)
	case reflect.Struct:
		b.WriteByte('{')
		t := rv.Type()
		for i := 0; i < rv.NumField() && b.Len() <= renderCap; i++ {
			if i > 0 {
				b.WriteByte(' ')
			}
			name := t.Field(i).Name
			b.WriteString(name)
			b.WriteByte(':')
			h.renderField(b, name, rv.Field(i), path, depth)
		}
		b.WriteByte('}')
	case reflect.Map:
		b.WriteString("map[")
		h.renderMap(b, rv, path, depth)
		b.WriteByte(']')
	case reflect.Slice, reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			// Bytes are text whatever the type around them: a defined
			// byte-slice type, a []byte the walk cannot Interface() and a
			// byte array all land here, and printed element by element they
			// would be decimals no value rule can match.
			writeBytes(w, byteView(rv))
			return
		}
		b.WriteByte('[')
		for i := 0; i < rv.Len(); i++ {
			if i > 0 {
				b.WriteByte(' ')
			}
			h.renderValue(b, rv.Index(i), path, depth+1)
			if b.Len() > renderCap {
				break
			}
		}
		b.WriteByte(']')
	default:
		// fmt prints the value a reflect.Value holds, unexported or not.
		// Through the capped writer: a string field is the most common
		// carrier of large text, and the cap must bound it too.
		_, _ = fmt.Fprint(w, rv)
	}
}

// maxSortedMapLen is the largest map rendered in sorted key order. Sorting
// needs every key formatted first, which for a map with a great many entries
// is exactly the unbounded work the render cap exists to prevent; a larger
// map is rendered in iteration order and cut at the cap.
const maxSortedMapLen = 1024

// renderMap writes the entries of the map rv as "key:value" pairs, stopping
// once the render cap is reached.
func (h *Handler) renderMap(b *strings.Builder, rv reflect.Value, path []string, depth int) {
	entry := func(n int, name string, v reflect.Value) {
		if n > 0 {
			b.WriteByte(' ')
		}
		_, _ = capWriter{b}.WriteString(name)
		b.WriteByte(':')
		h.renderField(b, name, v, path, depth)
	}
	if rv.Len() > maxSortedMapLen {
		iter := rv.MapRange()
		for n := 0; iter.Next() && b.Len() <= renderCap; n++ {
			entry(n, mapKeyName(iter.Key()), iter.Value())
		}
		return
	}
	keys := rv.MapKeys()
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = mapKeyName(k)
	}
	order := make([]int, len(keys))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool { return names[order[i]] < names[order[j]] })
	for n, i := range order {
		if b.Len() > renderCap {
			break
		}
		entry(n, names[i], rv.MapIndex(keys[i]))
	}
}

// mapKeyName formats a map key as fmt would, cut at the render cap: a key is
// caller data like any value and may be as large.
func mapKeyName(k reflect.Value) string {
	var nb strings.Builder
	_, _ = fmt.Fprint(capWriter{&nb}, k)
	return nb.String()
}

// binaryTag replaces bytes that are not text.
const binaryTag = "[REDACTED:binary]"

// writeBytes writes b as text, or binaryTag if what fits under the render cap
// is not valid UTF-8. Left to the Sanitizer, each invalid byte would become a tag
// and each printable one stay where it is, over a third of a random key. Valid
// text with control characters is still text: the Sanitizer replaces those.
func writeBytes(w capWriter, b []byte) {
	all := b
	if len(b) > renderCap {
		// The cut may fall inside a character. Drop the part of it that is
		// left, so that it does not make text look like binary.
		b = b[:renderCap]
		for i := 1; i < utf8.UTFMax; i++ {
			if c := b[len(b)-i]; utf8.RuneStart(c) {
				if !utf8.FullRune(b[len(b)-i:]) {
					b = b[:len(b)-i]
				}
				break
			}
		}
	}
	if !utf8.Valid(b) {
		w.b.WriteString(binaryTag)
		return
	}
	_, _ = w.Write(all)
}

// byteView returns the bytes of rv, a slice or array of a uint8 kind, without
// reading more than writeBytes can use, which is one byte more than the render
// cap: that tells it that there was more. A slice is returned as it is —
// reflect allows that for an unexported field too — and an array, which may
// not be addressable, is copied element by element.
func byteView(rv reflect.Value) []byte {
	if rv.Kind() == reflect.Slice {
		return rv.Bytes()
	}
	out := make([]byte, min(rv.Len(), renderCap+1))
	for i := range out {
		out[i] = byte(rv.Index(i).Uint()) //nolint:gosec // G115: the element kind is uint8
	}
	return out
}

// renderByMethod renders x, the value rv holds, through the first of its own
// rendering methods and reports whether it had one. LogValue comes first: a
// type that has it has said what a log may show. Then the order is fmt's for %v
// — Format, Error, String — followed by what the encoders honour, MarshalText
// and MarshalJSON, and last GoString. A
// value that has any of them is never walked, even when the method fails.
//
// slog's own Value and Attr come before all of these. Their String would print
// what a LogValuer inside hides, and an Attr has a key to check.
func (h *Handler) renderByMethod(b *strings.Builder, rv reflect.Value, x any, path []string, depth int) bool {
	w := capWriter{b}
	switch x := x.(type) {
	case slog.Value:
		h.renderLogValue(b, x, path, depth+1)
	case *slog.Value:
		if x == nil {
			b.WriteString("<nil>")
			break
		}
		h.renderLogValue(b, *x, path, depth+1)
	case slog.Attr:
		h.renderAttr(b, x, path, depth)
	case *slog.Attr:
		if x == nil {
			b.WriteString("<nil>")
			break
		}
		h.renderAttr(b, *x, path, depth)
	case slog.LogValuer:
		// Resolved here as slog resolves one at the attribute level, so the
		// type's chosen log form stands in for it at any depth.
		var v slog.Value
		if callGuarded(b, rv, func() { v = x.LogValue() }) {
			h.renderLogValue(b, v, path, depth+1)
		}
	case fmt.Formatter, error, fmt.Stringer:
		// Through fmt rather than a direct call, because fmt recovers a
		// panicking method.
		_, _ = fmt.Fprint(w, x)
	case encoding.TextMarshaler:
		var text []byte
		var err error
		if callGuarded(b, rv, func() { text, err = x.MarshalText() }) {
			writeMarshaled(w, text, err)
		}
	case json.Marshaler:
		// The JSON text as it stands, quotes included: the result is one
		// string for the Sanitizer, not a document.
		var text []byte
		var err error
		if callGuarded(b, rv, func() { text, err = x.MarshalJSON() }) {
			writeMarshaled(w, text, err)
		}
	case fmt.GoStringer:
		_, _ = fmt.Fprintf(w, "%#v", x)
	default:
		return false
	}
	return true
}

// writeMarshaled writes a MarshalText or MarshalJSON result, or the error tag
// when the method refused.
func writeMarshaled(w capWriter, text []byte, err error) {
	if err != nil {
		w.b.WriteString(marshalErrorTag)
		return
	}
	_, _ = w.Write(text)
}

// renderLogValue renders a resolved [slog.Value]: an Any value goes back
// through the walk, a group is rendered member by member in slog's own
// "[k=v k=v]" form with the key set applied, and every other kind is its
// String.
func (h *Handler) renderLogValue(b *strings.Builder, v slog.Value, path []string, depth int) {
	if depth > maxRenderDepth {
		b.WriteString("...")
		return
	}
	switch v.Kind() {
	case slog.KindLogValuer:
		// Not v.Resolve: it turns a panic into an error that holds a stack trace.
		x := v.LogValuer()
		h.renderByMethod(b, reflect.ValueOf(x), x, path, depth)
	case slog.KindAny:
		h.renderValue(b, reflect.ValueOf(v.Any()), path, depth)
	case slog.KindGroup:
		b.WriteByte('[')
		for i, a := range v.Group() {
			if b.Len() > renderCap {
				break
			}
			if i > 0 {
				b.WriteByte(' ')
			}
			h.renderAttr(b, a, path, depth)
		}
		b.WriteByte(']')
	default:
		_, _ = fmt.Fprint(capWriter{b}, v)
	}
}

// renderAttr renders a as slog's "k=v", redacting the value wholesale when the
// key, as components on top of path, is sensitive.
func (h *Handler) renderAttr(b *strings.Builder, a slog.Attr, path []string, depth int) {
	_, _ = capWriter{b}.WriteString(a.Key)
	b.WriteByte('=')
	comps := splitKey(a.Key)
	full := appendPath(path, comps)
	if h.keys.match(full, len(comps), isCountValue(a.Value)) {
		b.WriteString(keyTag)
		return
	}
	h.renderLogValue(b, a.Value, full, depth+1)
}

// renderField renders a named member (struct field or map entry), redacting
// it wholesale when the name — as components on top of path — is sensitive.
func (h *Handler) renderField(b *strings.Builder, name string, rv reflect.Value, path []string, depth int) {
	comps := splitKey(name)
	full := appendPath(path, comps)
	if h.keys.match(full, len(comps), isCount(rv)) {
		b.WriteString(keyTag)
		return
	}
	h.renderValue(b, rv, full, depth+1)
}

// ── Sensitive key matching ──────────────────────────────────────────────────

// keySet is the compiled sensitive-key list.
type keySet struct {
	entries []keyEntry
}

// keyEntry is one sensitive key.
type keyEntry struct {
	comps  []string // split and lower-cased
	plural bool     // a number or bool under it is not a secret
}

func (ks *keySet) add(name string, plural bool) {
	if comps := splitKey(name); len(comps) > 0 {
		ks.entries = append(ks.entries, keyEntry{comps, plural})
	}
}

// isCountValue is [isCount] for a [slog.Value]. A LogValuer is not one: it is
// not resolved to find out.
func isCountValue(v slog.Value) bool {
	switch v.Kind() {
	case slog.KindBool, slog.KindDuration, slog.KindFloat64, slog.KindInt64, slog.KindUint64:
		return true
	case slog.KindAny:
		return isCount(reflect.ValueOf(v.Any()))
	default:
		return false
	}
}

// isCount reports whether rv is a number or a bool, or leads to one.
func isCount(rv reflect.Value) bool {
	for range maxRenderDepth {
		if rv.Kind() != reflect.Pointer && rv.Kind() != reflect.Interface {
			break
		}
		rv = rv.Elem() // invalid for nil
	}
	switch rv.Kind() {
	case reflect.Bool, reflect.Float32, reflect.Float64,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return true
	default:
		return false
	}
}

// match reports whether some entry occurs as a contiguous run of components
// in path that overlaps the last keyComps components — the key's own. The
// components before those belong to enclosing groups, which were judged on
// their own when they were opened; they take part here only so that a
// multi-component entry can span a group name and a key. count says that the
// value is a number or a bool, which the plural entries do not cover.
func (ks *keySet) match(path []string, keyComps int, count bool) bool {
	if ks == nil || keyComps == 0 || len(path) == 0 {
		return false
	}
	keyStart := len(path) - keyComps
	for _, entry := range ks.entries {
		e := entry.comps
		if len(e) > len(path) || (entry.plural && count) {
			continue
		}
		// The run must reach into the key: its end lies past keyStart.
		for i := max(0, keyStart-len(e)+1); i+len(e) <= len(path); i++ {
			if equalComps(path[i:i+len(e)], e) {
				return true
			}
		}
	}
	return false
}

func equalComps(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// splitKey lower-cases key and splits it into components on every rune that
// is not a letter, a digit or a combining mark, on letter/digit boundaries
// and on CamelCase boundaries ("accessToken" → access, token; "HTTPPassword"
// → http, password; "user[password]" → user, password).
func splitKey(key string) []string {
	if key == "" {
		return nil
	}
	runes := []rune(key)
	var comps []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			comps = append(comps, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i, r := range runes {
		switch {
		case !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsMark(r):
			flush()
			continue
		case i > 0 && len(cur) > 0:
			prev := runes[i-1]
			switch {
			case unicode.IsDigit(r) != unicode.IsDigit(prev):
				flush()
			case unicode.IsUpper(r) && unicode.IsLower(prev):
				flush()
			case unicode.IsUpper(r) && unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1]):
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return comps
}

// discardHandler is a minimal slog.Handler that drops everything.
type discardHandler struct{}

func (discardHandler) Enabled(context.Context, slog.Level) bool  { return false }
func (discardHandler) Handle(context.Context, slog.Record) error { return nil }
func (h discardHandler) WithAttrs([]slog.Attr) slog.Handler      { return h }
func (h discardHandler) WithGroup(string) slog.Handler           { return h }

package secmemlint

import (
	"crypto"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ast/inspector"
	"golang.org/x/tools/go/types/typeutil"
)

// cnsa20 enables the report of secmem-crypto calls whose algorithm is not in
// CNSA 2.0, the list the NSA sets for US national security systems. It is off
// by default: outside those systems the algorithms it reports are sound. The
// flag is spelled like -strict in every driver, and is independent of it.
var cnsa20 bool //nolint:gochecknoglobals // go/analysis flag state is package-level by convention.

func init() { //nolint:gochecknoinits // registers the analyzer's -cnsa20 flag.
	Analyzer.Flags.BoolVar(&cnsa20, "cnsa20", false,
		"report calls to secmem-crypto functions whose algorithm is not in CNSA 2.0, the NSA's list for US national security systems")
}

// cnsaRule says what -cnsa20 makes of a call to one function or method of
// secmem-crypto. Exactly one of found, judge, listed and skip is set.
type cnsaRule struct {
	// found is the finding, for a function with one algorithm.
	found string
	// judge decides on the arguments. It returns "" when they name an
	// algorithm in CNSA 2.0, or when the source does not tell.
	judge func(c *checker, call *ast.CallExpr) string
	// use ends the finding: the replacement, if there is one.
	use string
	// listed marks a function whose algorithm is in CNSA 2.0.
	listed bool
	// skip says why calls are not reported.
	skip string
}

const (
	notCNSA20 = " is not in CNSA 2.0"
	// inCNSA10 is for the algorithms of CNSA 1.0, the list before (RFC 9151).
	inCNSA10 = notCNSA20 + " (it is in CNSA 1.0)"

	useGenerateMLDSA = "use GenerateMLDSASigner with mldsa.MLDSA87()"
	useNewMLDSA      = "use NewMLDSASigner with mldsa.MLDSA87()"
	useHMAC          = "use HMACSHA384Into or HMACSHA512Into"
	useHKDF          = "use HKDFSHA384Into or HKDFSHA512Into"
	useKDF           = "use PKCS8PBKDF2SHA512"
	useParamsKDF     = "use MarshalPKCS8PrivateKeyWithPassphraseParams with PKCS8PBKDF2SHA512"

	noPasswordHash = notCNSA20 + ", which lists no password hash"
	bcryptPBKDF    = "bcrypt_pbkdf" + notCNSA20
	opensshOnlyKDF = "the OpenSSH key format has no other key derivation"
	pbkdf2SHA256   = "PBKDF2 with SHA-256" + notCNSA20

	skipParser   = "the file decides which key it holds"
	skipCipher   = "the caller's cipher decides"
	skipKeySize  = "the key's length decides, which the source rarely shows: 32 bytes is AES-256, in CNSA 2.0"
	skipSigner   = "the signer decides"
	skipNoCrypto = "sets an option or draws random words; no algorithm of the list applies"
)

// cnsaRules is the one table behind -cnsa20: every exported function of
// secmem-crypto, and every method that writes a passphrase-protected key file.
// The other methods work on a key or workspace that is judged where it is made.
// TestCNSATableCoversSiblingSources fails for a function that is not here.
var cnsaRules = map[string]cnsaRule{ //nolint:gochecknoglobals // immutable lookup table.
	// Signatures.
	"GenerateEd25519Signer": {found: "Ed25519" + notCNSA20, use: useGenerateMLDSA},
	"NewEd25519Signer":      {found: "Ed25519" + notCNSA20, use: useNewMLDSA},
	"GenerateECDSASigner":   {judge: judgeCurve, use: useGenerateMLDSA},
	"NewECDSASigner":        {judge: judgeCurve, use: useNewMLDSA},
	"GenerateRSASigner":     {judge: judgeRSABits, use: useGenerateMLDSA},
	"NewRSASigner":          {found: rsaUnknownSize, use: useNewMLDSA},
	"GenerateMLDSASigner":   {judge: judgeMLDSA, use: "use mldsa.MLDSA87()"},
	"NewMLDSASigner":        {judge: judgeMLDSA, use: "use mldsa.MLDSA87()"},

	// Key establishment. ParseX25519Key reads one kind of key only, so its
	// algorithm is known, unlike the other parsers'.
	"GenerateX25519Key":            {found: "X25519" + notCNSA20, use: "use GenerateMLKEM1024Key"},
	"NewX25519Key":                 {found: "X25519" + notCNSA20, use: "use NewMLKEM1024Key"},
	"ParseX25519Key":               {found: "X25519" + notCNSA20, use: "use an ML-KEM-1024 key and ParseDecapsulationKey"},
	"ParseX25519KeyWithPassphrase": {found: "X25519" + notCNSA20, use: "use an ML-KEM-1024 key and ParseDecapsulationKeyWithPassphrase"},
	"GenerateMLKEM768Key":          {found: "ML-KEM-768" + notCNSA20, use: "use GenerateMLKEM1024Key"},
	"NewMLKEM768Key":               {found: "ML-KEM-768" + notCNSA20, use: "use NewMLKEM1024Key"},
	"Encapsulate768":               {found: "ML-KEM-768" + notCNSA20, use: "use Encapsulate1024"},
	"GenerateMLKEM1024Key":         {listed: true},
	"NewMLKEM1024Key":              {listed: true},
	"Encapsulate1024":              {listed: true},

	// HMAC and HKDF.
	"HMACSHA256Into": {found: "HMAC with SHA-256" + notCNSA20, use: useHMAC},
	"HKDFSHA256Into": {found: "HKDF with SHA-256" + notCNSA20, use: useHKDF},
	"HMACInto":       {judge: judgeHash("HMAC"), use: useHMAC},
	"HKDFInto":       {judge: judgeHash("HKDF"), use: useHKDF},
	"HMACSHA384Into": {listed: true},
	"HMACSHA512Into": {listed: true},
	"HKDFSHA384Into": {listed: true},
	"HKDFSHA512Into": {listed: true},

	// Passwords.
	"Argon2DeriveInto":   {found: "Argon2" + noPasswordHash},
	"Argon2IDKeyInto":    {found: "Argon2" + noPasswordHash},
	"Argon2Into":         {found: "Argon2" + noPasswordHash},
	"Argon2IntoContext":  {found: "Argon2" + noPasswordHash},
	"NewArgon2Workspace": {found: "Argon2" + noPasswordHash},
	"NewArgon2Pool":      {found: "Argon2" + noPasswordHash},
	"BcryptPBKDFInto":    {found: "bcrypt_pbkdf" + noPasswordHash},

	// Key files with a passphrase: the key derivation the file is written
	// with. The kind of key is judged where the key is made.
	"Ed25519Signer.MarshalOpenSSHPrivateKeyWithPassphrase":       {found: bcryptPBKDF, use: opensshOnlyKDF},
	"Ed25519Signer.MarshalOpenSSHPrivateKeyWithPassphraseParams": {found: bcryptPBKDF, use: opensshOnlyKDF},
	"Ed25519Signer.MarshalPKCS8PrivateKeyWithPassphrase":         {found: pbkdf2SHA256, use: useParamsKDF},
	"MLDSASigner.MarshalPKCS8PrivateKeyWithPassphrase":           {found: pbkdf2SHA256, use: useParamsKDF},
	"MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphrase":           {found: pbkdf2SHA256, use: useParamsKDF},
	"MLKEM1024Key.MarshalPKCS8PrivateKeyWithPassphrase":          {found: pbkdf2SHA256, use: useParamsKDF},
	"X25519Key.MarshalPKCS8PrivateKeyWithPassphrase":             {found: pbkdf2SHA256, use: useParamsKDF},
	"Ed25519Signer.MarshalPKCS8PrivateKeyWithPassphraseParams":   {judge: judgeKDF, use: useKDF},
	"MLDSASigner.MarshalPKCS8PrivateKeyWithPassphraseParams":     {judge: judgeKDF, use: useKDF},
	"MLKEM768Key.MarshalPKCS8PrivateKeyWithPassphraseParams":     {judge: judgeKDF, use: useKDF},
	"MLKEM1024Key.MarshalPKCS8PrivateKeyWithPassphraseParams":    {judge: judgeKDF, use: useKDF},
	"X25519Key.MarshalPKCS8PrivateKeyWithPassphraseParams":       {judge: judgeKDF, use: useKDF},

	// Not reported.
	"ParsePrivateKey":                     {skip: skipParser},
	"ParsePrivateKeyWithPassphrase":       {skip: skipParser},
	"ParseDecapsulationKey":               {skip: skipParser},
	"ParseDecapsulationKeyWithPassphrase": {skip: skipParser},
	"AsSSH":                               {skip: skipSigner},
	"OpenInto":                            {skip: skipCipher},
	"SealFrom":                            {skip: skipCipher},
	"WithAESGCM":                          {skip: skipKeySize},
	"GenerateDicewarePassphrase":          {skip: skipNoCrypto},
	"BufferOptions":                       {skip: skipNoCrypto},
	"AllowHeapTransients":                 {skip: skipNoCrypto},
	"AllowOutsideFIPSModule":              {skip: skipNoCrypto},
}

// cnsaKDFs are the PKCS8KDF constants of secmem-crypto and the finding for
// each. PBKDF2 with SHA-512 has none: CNSA 2.0 names no password-based key
// derivation, but it does list the hash.
var cnsaKDFs = map[string]string{ //nolint:gochecknoglobals // immutable lookup table.
	"PKCS8PBKDF2":       pbkdf2SHA256,
	"PKCS8Scrypt":       "scrypt" + notCNSA20,
	"PKCS8PBKDF2SHA512": "",
}

// cnsaCurves and cnsaMLDSA are the constructors of crypto/elliptic and
// crypto/mldsa a parameter is recognised by.
var (
	cnsaCurves = map[string]string{ //nolint:gochecknoglobals // immutable lookup table.
		"crypto/elliptic.P224": "ECDSA P-224" + notCNSA20,
		"crypto/elliptic.P256": "ECDSA P-256" + notCNSA20,
		"crypto/elliptic.P384": "ECDSA P-384" + inCNSA10,
		// RFC 9151 names P-384 only.
		"crypto/elliptic.P521": "ECDSA P-521" + notCNSA20,
	}
	cnsaMLDSA = map[string]string{ //nolint:gochecknoglobals // immutable lookup table.
		"crypto/mldsa.MLDSA44": "ML-DSA-44" + notCNSA20,
		"crypto/mldsa.MLDSA65": "ML-DSA-65" + notCNSA20,
	}
)

const (
	ecdsaUnknownCurve = "ECDSA" + notCNSA20 + " (P-384 is in CNSA 1.0)"
	rsaUnknownSize    = "RSA" + notCNSA20 + " (from 3072 bits it is in CNSA 1.0)"
)

// cnsaHashes are the hash constructors a KDF's hash argument is recognised by.
// SHA-384 and SHA-512 map to "", being in CNSA 2.0. A constructor that is not
// here is not judged.
var cnsaHashes = map[string]string{ //nolint:gochecknoglobals // immutable lookup table.
	"crypto/sha512.New384": "",
	"crypto/sha512.New":    "",

	"crypto/md5.New":           "MD5",
	"crypto/sha1.New":          "SHA-1",
	"crypto/sha256.New":        "SHA-256",
	"crypto/sha256.New224":     "SHA-224",
	"crypto/sha512.New512_224": "SHA-512/224",
	"crypto/sha512.New512_256": "SHA-512/256",
	"crypto/sha3.New224":       "SHA3-224",
	"crypto/sha3.New256":       "SHA3-256",
	"crypto/sha3.New384":       "SHA3-384",
	"crypto/sha3.New512":       "SHA3-512",

	"golang.org/x/crypto/sha3.New224":             "SHA3-224",
	"golang.org/x/crypto/sha3.New256":             "SHA3-256",
	"golang.org/x/crypto/sha3.New384":             "SHA3-384",
	"golang.org/x/crypto/sha3.New512":             "SHA3-512",
	"golang.org/x/crypto/sha3.NewLegacyKeccak256": "Keccak-256",
	"golang.org/x/crypto/sha3.NewLegacyKeccak512": "Keccak-512",
	"golang.org/x/crypto/blake2b.New256":          "BLAKE2b",
	"golang.org/x/crypto/blake2b.New384":          "BLAKE2b",
	"golang.org/x/crypto/blake2b.New512":          "BLAKE2b",
	"golang.org/x/crypto/blake2s.New256":          "BLAKE2s",
	"golang.org/x/crypto/ripemd160.New":           "RIPEMD-160",
	"golang.org/x/crypto/md4.New":                 "MD4",
}

// checkCNSA20 reports the calls to secmem-crypto that cnsaRules objects to, at
// the function's name.
func (c *checker) checkCNSA20(insp *inspector.Inspector) {
	insp.Preorder([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node) {
		call := n.(*ast.CallExpr)
		fn := typeutil.StaticCallee(c.pass.TypesInfo, call)
		if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != cryptoPkg {
			return
		}
		key := fn.Name()
		if recv := fn.Signature().Recv(); recv != nil {
			key = strings.TrimPrefix(namedTypeKey(recv.Type()), cryptoPkg+".") + "." + key
		}
		rule := cnsaRules[key]
		msg := rule.found
		if rule.judge != nil {
			msg = rule.judge(c, call)
		}
		if msg == "" {
			return
		}
		if rule.use != "" {
			msg += "; " + rule.use
		}
		c.report(calleePos(call), fn.Name()+": "+msg)
	})
}

// calleePos is where a call names its function: the line that matters when the
// receiver is a chain written over several.
func calleePos(call *ast.CallExpr) token.Pos {
	if sel, ok := unparen(call.Fun).(*ast.SelectorExpr); ok {
		return sel.Sel.Pos()
	}
	return call.Pos()
}

func judgeCurve(c *checker, call *ast.CallExpr) string {
	if msg, ok := cnsaCurves[c.calledBy(call.Args[0])]; ok {
		return msg
	}
	return ecdsaUnknownCurve
}

func judgeRSABits(c *checker, call *ast.CallExpr) string {
	bits, ok := c.intValue(call.Args[0])
	switch {
	case !ok:
		return rsaUnknownSize
	case bits < 3072:
		return fmt.Sprintf("RSA with %d bits%s", bits, notCNSA20)
	}
	return fmt.Sprintf("RSA with %d bits%s", bits, inCNSA10)
}

func judgeMLDSA(c *checker, call *ast.CallExpr) string {
	return cnsaMLDSA[c.calledBy(call.Args[0])]
}

func judgeHash(use string) func(*checker, *ast.CallExpr) string {
	return func(c *checker, call *ast.CallExpr) string {
		if name := c.hashName(call.Args[0]); name != "" {
			return use + " with " + name + notCNSA20
		}
		return ""
	}
}

// judgeKDF reads the KDF field of the PKCS8PassphraseParams, the last argument
// also when the method is called through a method expression.
func judgeKDF(c *checker, call *ast.CallExpr) string {
	field := c.kdfField(call.Args[len(call.Args)-1])
	if field == nil {
		return ""
	}
	v, ok := c.intValue(field)
	if !ok {
		return ""
	}
	scope := typeutil.StaticCallee(c.pass.TypesInfo, call).Pkg().Scope()
	for name, msg := range cnsaKDFs {
		k, ok := scope.Lookup(name).(*types.Const)
		if !ok {
			continue
		}
		if kv, exact := constant.Int64Val(constant.ToInt(k.Val())); exact && kv == v {
			return msg
		}
	}
	return ""
}

// kdfField returns the value of the KDF field of a PKCS8PassphraseParams
// written as a literal, or held in a variable whose KDF is set once: by its
// only literal, or by one assignment to the field. It returns nil otherwise.
func (c *checker) kdfField(expr ast.Expr) ast.Expr {
	if lit, ok := unparen(expr).(*ast.CompositeLit); ok {
		return kdfElement(lit)
	}
	v := c.localVar(expr)
	if v == nil {
		return nil
	}
	var field ast.Expr
	if def, ok := c.defs.singleDef(v); ok {
		lit, ok := unparen(def).(*ast.CompositeLit)
		if !ok {
			return nil
		}
		field = kdfElement(lit)
	} else if e := c.defs.vars[v]; e == nil || e.opaque != 0 || len(e.defs) != 0 {
		return nil
	}
	for _, w := range c.defs.paths[v] {
		if len(w.path.steps) == 0 || w.path.steps[0].field != "KDF" {
			continue
		}
		if field != nil || w.opaque {
			return nil // set more than once, or in a way the index cannot express
		}
		field = w.expr
	}
	return field
}

func kdfElement(lit *ast.CompositeLit) ast.Expr {
	for i, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			if i == 0 {
				return el // unkeyed: KDF is the first field
			}
			return nil
		}
		if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "KDF" {
			return kv.Value
		}
	}
	return nil
}

// localVar returns the variable expr names if every write to it is in this
// package's source: a local or an unexported package variable. A parameter has
// a value from elsewhere, and an exported variable may be set elsewhere.
func (c *checker) localVar(expr ast.Expr) *types.Var {
	v := c.defs.varOf(c.pass, expr)
	if v == nil {
		return nil
	}
	if v.Kind() == types.LocalVar || (v.Kind() == types.PackageVar && !v.Exported()) {
		return v
	}
	return nil
}

// valueOf follows variables that are written once to the value they hold.
func (c *checker) valueOf(expr ast.Expr) ast.Expr {
	expr = unparen(expr)
	for range 8 { // bounded, for a = b; b = a
		v := c.localVar(expr)
		if v == nil {
			break
		}
		def, ok := c.defs.singleDef(v)
		if !ok {
			break
		}
		expr = unparen(def)
	}
	return expr
}

func (c *checker) intValue(expr ast.Expr) (int64, bool) {
	val := c.pass.TypesInfo.Types[c.valueOf(expr)].Value
	if val == nil {
		return 0, false
	}
	return constant.Int64Val(constant.ToInt(val))
}

// calledBy returns "import/path.Name" of the package-level function whose
// result expr is, or "".
func (c *checker) calledBy(expr ast.Expr) string {
	call, ok := c.valueOf(expr).(*ast.CallExpr)
	if !ok {
		return ""
	}
	return funcKey(typeutil.StaticCallee(c.pass.TypesInfo, call))
}

func funcKey(fn *types.Func) string {
	if fn == nil || fn.Pkg() == nil || fn.Signature().Recv() != nil {
		return ""
	}
	return fn.Pkg().Path() + "." + fn.Name()
}

// hashName returns the name of the hash a func() hash.Hash makes when it is
// recognisably one that is not in CNSA 2.0, and "" otherwise. Recognised are a
// hash package's constructor, crypto.SHA256.New and the like, and a function
// literal or a function of this package that only returns a new hash, the form
// crypto/sha3 and BLAKE2 need.
func (c *checker) hashName(expr ast.Expr) string {
	expr = c.valueOf(expr)
	if lit, ok := expr.(*ast.FuncLit); ok {
		return c.returnedHash(lit.Body)
	}
	if name, ok := c.cryptoHash(expr); ok {
		return name
	}
	fn := usedFunc(c.pass, expr)
	if fn == nil {
		return ""
	}
	if name, ok := cnsaHashes[funcKey(fn)]; ok {
		return name
	}
	if decl := c.defs.funcDecls[fn]; decl != nil && decl.Recv == nil {
		return c.returnedHash(decl.Body)
	}
	return ""
}

// returnedHash is hashName for the body of a function with one return, whose
// result is a call of a known constructor or the variable that holds it.
func (c *checker) returnedHash(body *ast.BlockStmt) string {
	if body == nil {
		return ""
	}
	var returns []*ast.ReturnStmt
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			returns = append(returns, n)
		}
		return true
	})
	if len(returns) != 1 || len(returns[0].Results) != 1 {
		return ""
	}
	expr := c.valueOf(returns[0].Results[0])
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		// h, _ := blake2b.New256(nil); return h
		v := c.localVar(expr)
		if v == nil {
			return ""
		}
		var idx int
		if call, idx, ok = c.defs.singleTupleDef(v); !ok || idx != 0 {
			return ""
		}
	}
	if name, ok := c.cryptoHash(call.Fun); ok {
		return name
	}
	return cnsaHashes[funcKey(typeutil.StaticCallee(c.pass.TypesInfo, call))]
}

// cryptoHash recognises the method value New of a constant crypto.Hash. The
// name is "" for SHA-384 and SHA-512.
func (c *checker) cryptoHash(expr ast.Expr) (name string, ok bool) {
	sel, isSel := unparen(expr).(*ast.SelectorExpr)
	if !isSel || sel.Sel.Name != "New" {
		return "", false
	}
	tv := c.pass.TypesInfo.Types[sel.X]
	if tv.Value == nil || namedTypeKey(tv.Type) != "crypto.Hash" {
		return "", false
	}
	v, exact := constant.Uint64Val(tv.Value)
	if !exact {
		return "", false
	}
	switch h := crypto.Hash(v); h {
	case crypto.SHA384, crypto.SHA512:
		return "", true
	default:
		return h.String(), true
	}
}

// usedFunc returns the function expr names without calling it.
func usedFunc(pass *analysis.Pass, expr ast.Expr) *types.Func {
	var id *ast.Ident
	switch e := unparen(expr).(type) {
	case *ast.Ident:
		id = e
	case *ast.SelectorExpr:
		id = e.Sel
	default:
		return nil
	}
	fn, _ := pass.TypesInfo.Uses[id].(*types.Func)
	return fn
}

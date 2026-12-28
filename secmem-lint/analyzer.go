package secmemlint

import (
	"errors"
	"go/ast"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/ctrlflow"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"
	"golang.org/x/tools/go/types/typeutil"
)

const (
	secmemPkg  = "github.com/deadpoets/secmem"
	cryptoPkg  = "github.com/deadpoets/secmem/secmem-crypto"
	diagPrefix = "secmem-lint: "
)

// Analyzer is the secmem-lint analysis pass. It is exported so it can be driven
// by cmd/secmem-lint (singlechecker, for `go vet -vettool`) or by another
// go/analysis driver.
var Analyzer = &analysis.Analyzer{ //nolint:gochecknoglobals // go/analysis convention: the analyzer is an exported package-level var.
	Name:      "secmemlint",
	Doc:       "flags secret material escaping a secmem borrowing closure",
	URL:       "https://github.com/deadpoets/secmem/tree/main/secmem-lint",
	Requires:  []*analysis.Analyzer{inspect.Analyzer, ctrlflow.Analyzer},
	Run:       run,
	FactTypes: []analysis.Fact{new(borrowWrapper), new(endsProcess)},
}

// checker carries the per-pass state shared by every check.
type checker struct {
	pass     *analysis.Pass
	sup      *suppressor
	defs     *defIndex
	reported map[reportKey]bool
	// wrappers are this package's borrowing wrappers and their forwarded
	// parameter indices; forwarded are those parameters (see borrowWrapper).
	wrappers  map[*types.Func][]int
	forwarded map[*types.Var]bool
}

type reportKey struct {
	pos token.Pos
	msg string
}

func run(pass *analysis.Pass) (any, error) {
	insp, ok := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	if !ok {
		return nil, errors.New("secmem-lint: missing inspect analyzer result")
	}
	c := &checker{
		pass:      pass,
		sup:       newSuppressor(pass),
		defs:      buildDefIndex(pass),
		reported:  make(map[reportKey]bool),
		wrappers:  make(map[*types.Func][]int),
		forwarded: make(map[*types.Var]bool),
	}
	c.findWrappers()

	insp.WithStack([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node, push bool, stack []ast.Node) bool {
		if !push {
			return true
		}
		call := n.(*ast.CallExpr)
		// A wrapper forwarding several closures borrows each of them: every
		// forwarded argument is resolved and checked on its own.
		for _, b := range c.borrowAccessors(call, stack) {
			c.checkBorrow(b.acc, b.status)
		}
		return true
	})
	c.checkExposeCalls(insp)
	c.checkCopyOut(insp)
	c.checkProcessExits()
	if strict {
		checkSecretNamedStrings(pass, insp, c.sup)
		checkMissingDestroy(pass, insp, c.sup)
	}
	if cnsa20 {
		c.checkCNSA20(insp)
	}
	return nil, nil //nolint:nilnil // go/analysis Run returns (nil result, nil error) when it has no Result to publish.
}

// checkBorrow runs the closure checks on one borrowed closure, or, in strict
// mode, reports why it cannot.
func (c *checker) checkBorrow(acc accessor, status accessorStatus) {
	switch status {
	case unresolvedClosure:
		// The closure is something the analyzer cannot see into — a value
		// returned by a call, a method value, a field. Silence would let a
		// project believe it is covered; strict mode says so instead.
		// A wrapper's forwarded parameter is an exception: its closures
		// are checked where they are written, at the wrapper's call sites.
		// Another is secmem.SecureWipe, which only clears the buffer.
		if strict && !c.isForwardedParam(acc.closureArg) && !c.isSecureWipe(acc.closureArg) {
			c.report(acc.closureArg.Pos(),
				"borrowed closure is not a function literal and cannot be checked; pass a func literal, a local variable assigned one, or a function declared in this package")
		}
		return
	case unresolvedCallee:
		// The call goes through a variable that holds a borrowing method
		// value on some assignments and something else on others, so
		// whether the closure is borrowed at all is a runtime question.
		// The literal is not checked; strict mode says so.
		if strict {
			c.report(acc.closureArg.Pos(),
				"closure passed through a variable that is sometimes a borrowing method value and sometimes not; it cannot be checked — bind the accessor once or call it directly")
		}
		return
	}
	c.checkCallbackEscapes(acc)
	c.checkReentrancy(acc)
}

// report emits a finding with the shared secmem-lint prefix, unless the line is
// suppressed or the identical finding was already emitted. The same closure
// body can be reached from several call sites (a named function or a closure
// variable passed to WithBytes twice); a finding with the same position and
// message is reported once.
func (c *checker) report(pos token.Pos, msg string) {
	key := reportKey{pos, msg}
	if c.reported[key] {
		return
	}
	c.reported[key] = true
	report(c.pass, c.sup, pos, msg)
}

// accessor is a recognized secmem borrowing-closure call —
// recv.Method(func(p []byte) { ... }) — with the closure resolved to a body.
//
// Receiver and parameters are identified by types.Object rather than by name
// or AST shape. Names are the wrong key twice over: a receiver written as a
// field selector (s.buf) is not an identifier at all, and a borrowed
// parameter's name can be shadowed by an unrelated variable that matches.
type accessor struct {
	call       *ast.CallExpr
	method     *types.Func
	recvExpr   ast.Expr       // the receiver expression as written; nil if undecidable
	recv       []types.Object // receiver identity chain, nil if undecidable
	closureArg ast.Expr       // the argument the closure was resolved from
	node       ast.Node       // *ast.FuncLit or *ast.FuncDecl: the closure's extent
	body       *ast.BlockStmt
	params     map[types.Object]bool // its []byte parameters (the borrowed slices)
	// otherBorrowed are the []byte parameters of the other borrowing closures
	// this one is syntactically nested inside or contains. Each is secure
	// memory: writing into one is the documented decrypt-into pattern, not an
	// escape, whichever way round the two borrows nest.
	otherBorrowed map[types.Object]bool
}

type accessorStatus int

const (
	notBorrow accessorStatus = iota
	resolved
	unresolvedClosure
	unresolvedCallee
)

// methodCall is a call resolved to the method it invokes: the receiver
// expression as written (nil when the call goes through a variable bound to
// method values of more than one receiver) and the embedded fields the method
// was promoted through, so that e.Len() and e.SecureBuffer.Len() — the same
// buffer, spelled with and without the promotion — get the same identity.
type methodCall struct {
	method   *types.Func
	recv     ast.Expr
	embedded []types.Object
	shift    int // 1 for a method expression, whose first argument is the receiver
}

// receiverKeyOf builds the identity chain of a resolved method call's receiver:
// the chain of the receiver expression (see checker.receiverKey) extended by
// the embedded fields the method was promoted through.
func (c *checker) receiverKeyOf(mc methodCall) ([]types.Object, bool) {
	if mc.recv == nil {
		return nil, false
	}
	base, ok := c.receiverKey(mc.recv, 0)
	if !ok {
		return nil, false
	}
	key := make([]types.Object, 0, len(base)+len(mc.embedded))
	key = append(key, base...)
	return append(key, mc.embedded...), true
}

// borrowedClosure is one closure a borrowing call borrows, and whether it
// could be resolved.
type borrowedClosure struct {
	acc    accessor
	status accessorStatus
}

// borrowAccessors reports whether call is a secmem borrowing accessor (or a
// borrowing wrapper) and, if so, resolves each closure it borrows: one for an
// accessor, one per forwarded parameter for a wrapper. It returns nil when
// call is not a borrowing call. Matching is type-aware: the method must be
// declared on a secmem (or secmem-crypto) type, or on an interface whose
// method has the borrowing shape, so an unrelated WithBytes on some other
// library's concrete type is not flagged.
func (c *checker) borrowAccessors(call *ast.CallExpr, stack []ast.Node) []borrowedClosure {
	mc, status := c.borrowCallee(call)
	if status == notBorrow {
		return nil
	}
	var out []borrowedClosure
	for _, arg := range c.closureArgumentsOf(call, mc) {
		acc, st := c.resolveBorrow(call, mc, status, arg, stack)
		out = append(out, borrowedClosure{acc, st})
	}
	return out
}

// resolveBorrow resolves one closure argument arg of the borrowing call call.
func (c *checker) resolveBorrow(call *ast.CallExpr, mc methodCall, status accessorStatus, arg ast.Expr, stack []ast.Node) (accessor, accessorStatus) {
	acc := accessor{call: call, method: mc.method, recvExpr: mc.recv, closureArg: arg}
	if status == unresolvedCallee {
		return acc, unresolvedCallee
	}
	acc.node, acc.body = c.resolveClosure(arg)
	if acc.body == nil {
		return acc, unresolvedClosure
	}
	// The parameters are decided on the closure's type AT THE CALL, which for
	// a generic function passed by name (func leak[T ~[]byte](b T)) is the
	// instantiated signature; the declared one says only T.
	acc.params = c.byteSliceParams(closureType(acc.node), c.pass.TypesInfo.TypeOf(arg))
	acc.recv, _ = c.receiverKeyOf(mc)
	acc.otherBorrowed = make(map[types.Object]bool)
	for _, anc := range stack {
		if pc, ok := anc.(*ast.CallExpr); ok && pc != call {
			c.addBorrowedParams(pc, acc.otherBorrowed)
		}
	}
	ast.Inspect(acc.body, func(n ast.Node) bool {
		if pc, ok := n.(*ast.CallExpr); ok {
			c.addBorrowedParams(pc, acc.otherBorrowed)
		}
		return true
	})
	return acc, resolved
}

// addBorrowedParams adds the []byte parameters of the func literals a
// borrowing call is passed (if call is one) to set.
func (c *checker) addBorrowedParams(call *ast.CallExpr, set map[types.Object]bool) {
	mc, status := c.borrowCallee(call)
	if status != resolved {
		return
	}
	for _, arg := range c.closureArgumentsOf(call, mc) {
		if lit, ok := arg.(*ast.FuncLit); ok {
			for p := range c.byteSliceParams(lit.Type, c.pass.TypesInfo.TypeOf(lit)) {
				set[p] = true
			}
		}
	}
}

// borrowCallee resolves the method a call invokes and the receiver expression
// it is invoked on, when that method is a borrowing accessor. The spellings
// understood are the direct recv.WithBytes(...), the method expression
// (*secmem.SecureBuffer).WithBytes(recv, ...), and a call through a local
// variable holding the method value (f := recv.WithBytes; f(...)) — bound once
// to one receiver, or several times to borrowing accessors of several
// receivers (the closure is still borrowed and is checked; only the receiver's
// identity is unknown). A variable that is a borrowing method value on some
// assignments and something else on others is unresolvedCallee. A call of a
// borrowing wrapper (see borrowWrapper) resolves too, with no receiver.
func (c *checker) borrowCallee(call *ast.CallExpr) (methodCall, accessorStatus) {
	if id, ok := unparen(call.Fun).(*ast.Ident); ok {
		if _, ok := c.pass.TypesInfo.Uses[id].(*types.Var); ok {
			return c.borrowCalleeVar(call, id)
		}
	}
	if mc, ok := c.methodCallOf(call); ok && isBorrowMethod(mc.method) {
		return mc, resolved
	}
	if mc, ok := c.wrapperCall(call); ok {
		return mc, resolved
	}
	return methodCall{}, notBorrow
}

// borrowCalleeVar resolves a call through a variable: every value the variable
// is ever assigned must be a borrowing method value.
func (c *checker) borrowCalleeVar(call *ast.CallExpr, id *ast.Ident) (methodCall, accessorStatus) {
	v, ok := c.pass.TypesInfo.Uses[id].(*types.Var)
	if !ok {
		return methodCall{}, notBorrow
	}
	e := c.defs.vars[v]
	if e == nil || len(e.defs) == 0 {
		return methodCall{}, notBorrow
	}
	var first methodCall
	borrowing, total := 0, 0
	for _, def := range e.defs {
		total++
		if def.tuple {
			continue
		}
		mc, ok := c.methodCallOf(&ast.CallExpr{Fun: def.expr, Args: call.Args})
		if !ok {
			continue
		}
		if !isBorrowMethod(mc.method) {
			if mc, ok = c.wrapperCall(&ast.CallExpr{Fun: def.expr, Args: call.Args}); !ok {
				continue
			}
		}
		if borrowing == 0 {
			first = mc
		}
		borrowing++
	}
	switch {
	case borrowing == 0:
		return methodCall{}, notBorrow
	case borrowing < total || e.opaque != 0:
		return methodCall{}, unresolvedCallee
	case borrowing > 1:
		first.recv, first.embedded = nil, nil // several receivers: identity undecidable
	}
	return first, resolved
}

// methodCallOf resolves the method a call invokes, when its function is spelled
// as a method value (recv.M, possibly via an identifier bound once to one) or a
// method expression ((*T).M with the receiver as the first argument).
func (c *checker) methodCallOf(call *ast.CallExpr) (methodCall, bool) {
	sel, ok := c.methodSelector(call.Fun)
	if !ok {
		return methodCall{}, false
	}
	selection, ok := c.pass.TypesInfo.Selections[sel]
	if !ok {
		return methodCall{}, false
	}
	m, ok := selection.Obj().(*types.Func)
	if !ok {
		return methodCall{}, false
	}
	var recv ast.Expr
	shift := 0
	switch selection.Kind() {
	case types.MethodVal:
		recv = sel.X
	case types.MethodExpr:
		if len(call.Args) == 0 {
			return methodCall{}, false
		}
		recv = call.Args[0]
		shift = 1
	default:
		return methodCall{}, false
	}
	index := selection.Index()
	return methodCall{
		method:   m,
		recv:     recv,
		embedded: embeddedFields(c.pass.TypesInfo.TypeOf(recv), index[:len(index)-1]),
		shift:    shift,
	}, true
}

// embeddedFields returns the field objects a promoted selection walks through,
// starting from a value of type t (the receiver as written).
func embeddedFields(t types.Type, index []int) []types.Object {
	if len(index) == 0 || t == nil {
		return nil
	}
	fields := make([]types.Object, 0, len(index))
	for _, i := range index {
		t = types.Unalias(t)
		if p, ok := t.Underlying().(*types.Pointer); ok {
			t = types.Unalias(p.Elem())
		}
		st, ok := t.Underlying().(*types.Struct)
		if !ok || i >= st.NumFields() {
			return fields
		}
		f := st.Field(i)
		fields = append(fields, f)
		t = f.Type()
	}
	return fields
}

// methodSelector returns the selector expression a call's function ultimately
// names: the selector itself, or — for an identifier bound once to a method
// value — the selector it was bound to.
func (c *checker) methodSelector(fun ast.Expr) (*ast.SelectorExpr, bool) {
	switch f := unparen(fun).(type) {
	case *ast.SelectorExpr:
		return f, true
	case *ast.Ident:
		v, ok := c.pass.TypesInfo.Uses[f].(*types.Var)
		if !ok {
			return nil, false
		}
		def, ok := c.defs.singleDef(v)
		if !ok {
			return nil, false
		}
		sel, ok := unparen(def).(*ast.SelectorExpr)
		return sel, ok
	}
	return nil, false
}

// borrowMethods names, per package, the methods that lend their receiver's
// bytes to a closure for the duration of the call.
var borrowMethods = map[string]map[string]bool{ //nolint:gochecknoglobals // immutable lookup table.
	secmemPkg: {"WithBytes": true, "WithBytesErr": true},
	cryptoPkg: {"WithScalar": true, "WithSeed": true, "WithDER": true},
}

// isBorrowMethod reports whether m is a borrowing accessor: one of the known
// methods on a secmem / secmem-crypto type, or — the interface heuristic — a
// method of the same name and shape (one func parameter taking a []byte)
// declared on an interface, since a *secmem.SecureBuffer held behind an
// interface is still the same buffer.
func isBorrowMethod(m *types.Func) bool {
	if m.Pkg() == nil {
		return false
	}
	if names, ok := borrowMethods[m.Pkg().Path()]; ok {
		return names[m.Name()]
	}
	if !borrowMethods[secmemPkg][m.Name()] && !borrowMethods[cryptoPkg][m.Name()] {
		return false
	}
	sig, ok := m.Type().(*types.Signature)
	if !ok || sig.Recv() == nil || !types.IsInterface(sig.Recv().Type()) {
		return false
	}
	return sig.Params().Len() == 1 && isBorrowClosureType(sig.Params().At(0).Type())
}

// isBorrowClosureType reports whether t is a func type with a []byte parameter.
func isBorrowClosureType(t types.Type) bool {
	sig, ok := types.Unalias(t).Underlying().(*types.Signature)
	if !ok {
		return false
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if isByteSliceType(sig.Params().At(i).Type()) {
			return true
		}
	}
	return false
}

// closureArgument returns the argument carrying the borrowing closure: the
// first one whose static type is a func taking a []byte.
func (c *checker) closureArgument(call *ast.CallExpr) ast.Expr {
	for _, arg := range call.Args {
		if t := c.pass.TypesInfo.TypeOf(arg); t != nil && isBorrowClosureType(t) {
			return arg
		}
	}
	return nil
}

// resolveClosure finds the function body a closure argument stands for:
//
//   - a func literal;
//   - an identifier bound exactly once (fn := func(b []byte) {...}) to a func
//     literal;
//   - an identifier naming a function declared at package level in the
//     package under analysis, bare (leak) or explicitly instantiated
//     (leak[[]byte]).
//
// Anything else — a call result, a method value, a field, a variable assigned
// more than once, a function from another package — resolves to nil.
func (c *checker) resolveClosure(arg ast.Expr) (ast.Node, *ast.BlockStmt) {
	switch e := unparen(arg).(type) {
	case *ast.FuncLit:
		return e, e.Body
	case *ast.Ident:
		switch obj := c.pass.TypesInfo.Uses[e].(type) {
		case *types.Var:
			def, ok := c.defs.singleDef(obj)
			if !ok {
				return nil, nil
			}
			if lit, ok := unparen(def).(*ast.FuncLit); ok {
				return lit, lit.Body
			}
		case *types.Func:
			return c.funcDeclOf(obj)
		}
	case *ast.IndexExpr:
		return c.resolveInstantiation(e.X)
	case *ast.IndexListExpr:
		return c.resolveInstantiation(e.X)
	}
	return nil, nil
}

// isSecureWipe reports whether a closure argument is secmem.SecureWipe itself,
// or a variable that only ever holds it.
func (c *checker) isSecureWipe(arg ast.Expr) bool {
	arg = unparen(arg)
	if id, ok := arg.(*ast.Ident); ok {
		if v, ok := c.pass.TypesInfo.Uses[id].(*types.Var); ok {
			def, ok := c.defs.singleDef(v)
			if !ok {
				return false
			}
			arg = unparen(def)
		}
	}
	id, ok := arg.(*ast.Ident) // under a dot import
	if sel, isSel := arg.(*ast.SelectorExpr); isSel {
		id, ok = sel.Sel, true
	}
	if !ok {
		return false
	}
	fn, ok := c.pass.TypesInfo.Uses[id].(*types.Func)
	return ok && fn.Pkg() != nil && fn.Pkg().Path() == secmemPkg && fn.Name() == "SecureWipe"
}

// resolveInstantiation resolves the function an explicit instantiation
// (leak[[]byte], leak[K, V]) names to its declaration in this package. Uses
// records the generic function itself for the instantiated identifier, which
// is the key funcDecls is built on; the instantiated signature is read off the
// argument's type where the parameters are decided (see byteSliceParams).
func (c *checker) resolveInstantiation(fun ast.Expr) (ast.Node, *ast.BlockStmt) {
	id, ok := unparen(fun).(*ast.Ident)
	if !ok {
		return nil, nil
	}
	fn, ok := c.pass.TypesInfo.Uses[id].(*types.Func)
	if !ok {
		return nil, nil
	}
	return c.funcDeclOf(fn)
}

// funcDeclOf returns the declaration of a function in the package under
// analysis, when it has a body.
func (c *checker) funcDeclOf(fn *types.Func) (ast.Node, *ast.BlockStmt) {
	if decl := c.defs.funcDecls[fn]; decl != nil && decl.Body != nil {
		return decl, decl.Body
	}
	return nil, nil
}

func closureType(node ast.Node) *ast.FuncType {
	switch n := node.(type) {
	case *ast.FuncLit:
		return n.Type
	case *ast.FuncDecl:
		return n.Type
	}
	return nil
}

// receiverKey builds a comparison key for a receiver expression: the chain of
// objects from the root identifier through any field selections, so buf and
// s.buf and s.inner.buf each get a key that can be compared for identity. A
// local bound exactly once to another receiver expression (b2 := buf) resolves
// to that expression's key.
//
// It reports false for shapes whose identity cannot be decided statically —
// index expressions, calls, type assertions. bufs[i] and bufs[j] are written
// alike and need not be the same buffer, and getBuf() twice need not return the
// same one, so treating them as equal would be a false positive on a linter
// whose findings block a build.
func (c *checker) receiverKey(expr ast.Expr, depth int) ([]types.Object, bool) {
	const maxAliasDepth = 8
	switch e := expr.(type) {
	case *ast.Ident:
		obj := c.pass.TypesInfo.ObjectOf(e)
		if obj == nil {
			return nil, false
		}
		if v, ok := obj.(*types.Var); ok && depth < maxAliasDepth {
			if def, ok := c.defs.singleDef(v); ok && (isReceiverShaped(def) || c.secretOf(def) != nil) {
				return c.receiverKey(def, depth+1)
			}
		}
		return []types.Object{obj}, true

	case *ast.ParenExpr:
		return c.receiverKey(e.X, depth)

	case *ast.CallExpr:
		if secret := c.secretOf(e); secret != nil {
			return c.receiverKey(secret, depth)
		}

	case *ast.StarExpr:
		// (*p).WithBytes(...) names the same buffer as p.WithBytes(...).
		return c.receiverKey(e.X, depth)

	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return c.receiverKey(e.X, depth)
		}

	case *ast.SelectorExpr:
		base, ok := c.receiverKey(e.X, depth)
		if !ok {
			return nil, false
		}
		field := c.pass.TypesInfo.ObjectOf(e.Sel)
		if field == nil {
			return nil, false
		}
		key := make([]types.Object, 0, len(base)+1)
		key = append(key, base...)
		return append(key, field), true
	}
	return nil, false
}

// secretOf returns s when expr is s.Buffer() on a secmem.Secret, which returns
// the buffer s is made of, and nil for anything else.
func (c *checker) secretOf(expr ast.Expr) ast.Expr {
	call, ok := unparen(expr).(*ast.CallExpr)
	if !ok || !isSecretBuffer(c.pass, call) {
		return nil
	}
	if sel, ok := unparen(call.Fun).(*ast.SelectorExpr); ok {
		return sel.X
	}
	return nil
}

// isSecretBuffer reports whether call is Secret.Buffer.
func isSecretBuffer(pass *analysis.Pass, call *ast.CallExpr) bool {
	fn := typeutil.StaticCallee(pass.TypesInfo, call)
	return fn != nil && fn.Name() == "Buffer" && fn.Signature().Recv() != nil &&
		namedTypeKey(fn.Signature().Recv().Type()) == secmemPkg+".Secret"
}

// isReceiverShaped reports whether expr is a plain name / field / deref chain —
// the shapes an alias assignment can be followed through.
func isReceiverShaped(expr ast.Expr) bool {
	switch e := unparen(expr).(type) {
	case *ast.Ident:
		return e.Name != "nil"
	case *ast.StarExpr:
		return isReceiverShaped(e.X)
	case *ast.UnaryExpr:
		return e.Op == token.AND && isReceiverShaped(e.X)
	case *ast.SelectorExpr:
		return isReceiverShaped(e.X)
	}
	return false
}

// sameReceiver reports whether two receiver keys name the same buffer.
func sameReceiver(a, b []types.Object) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// byteSliceParams returns the function's []byte parameters — the borrowed
// slices whose escape the checks track. Each declared parameter is decided on
// the corresponding parameter of sig, the closure's type where it is passed:
// for a generic function that is the instantiated signature, in which a
// parameter declared as T ~[]byte is a []byte. Without sig (or past its end)
// the declared type is used, resolved so that a parameter declared through an
// alias (type raw = []byte) is still tracked.
func (c *checker) byteSliceParams(ft *ast.FuncType, closureType types.Type) map[types.Object]bool {
	objs := make(map[types.Object]bool)
	if ft == nil || ft.Params == nil {
		return objs
	}
	var params *types.Tuple
	if closureType != nil {
		if sig, ok := types.Unalias(closureType).Underlying().(*types.Signature); ok {
			params = sig.Params()
		}
	}
	idx := 0
	for _, field := range ft.Params.List {
		n := len(field.Names)
		if n == 0 {
			n = 1 // an unnamed parameter still occupies a position
		}
		t := c.pass.TypesInfo.TypeOf(field.Type)
		if params != nil && idx < params.Len() {
			t = params.At(idx).Type()
		}
		idx += n
		if !isByteSliceType(t) {
			continue
		}
		for _, name := range field.Names {
			if name.Name == "_" {
				continue
			}
			if obj := c.pass.TypesInfo.ObjectOf(name); obj != nil {
				objs[obj] = true
			}
		}
	}
	return objs
}

func isByteSliceType(t types.Type) bool {
	if t == nil {
		return false
	}
	s, ok := types.Unalias(t).Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := s.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Uint8
}

// namedTypeKey returns "import/path.TypeName" for a (pointer to a) named or
// aliased type from another package, or "" for anything else.
func namedTypeKey(t types.Type) string {
	if t == nil {
		return ""
	}
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	named, ok := t.(*types.Named)
	if !ok || named.Obj() == nil || named.Obj().Pkg() == nil {
		return ""
	}
	return named.Obj().Pkg().Path() + "." + named.Obj().Name()
}

// --- suppression: //secmem:allow reason, or //nolint:secmem-lint, for the finding's line ---

// allowDirective is this tool's own directive. It has the form gofmt leaves
// alone and golangci-lint does not read.
const allowDirective = "//secmem:allow"

// Added to a finding whose line has a directive that looks as if it should
// have suppressed it.
const (
	hintNoReason   = " (the //secmem:allow here does not count without a reason: write //secmem:allow and why the finding is acceptable)"
	hintBareNolint = " (the bare //nolint here does not count: write //secmem:allow and a reason)"
)

// suppressor holds the directives of a package by the line they apply to.
type suppressor struct {
	allowed map[string]bool
	hints   map[string]string
}

func newSuppressor(pass *analysis.Pass) *suppressor {
	s := &suppressor{allowed: make(map[string]bool), hints: make(map[string]string)}
	for _, f := range pass.Files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				s.add(pass, c)
			}
		}
	}
	return s
}

func (s *suppressor) add(pass *analysis.Pass, c *ast.Comment) {
	p := pass.Fset.Position(c.Pos())
	key := lineKey(p.Filename, p.Line)
	if reason, ok := parseAllow(c.Text); ok {
		if aloneOnLine(pass, c.Pos()) {
			key = lineKey(p.Filename, p.Line+1)
		}
		if reason == "" {
			s.hints[key] = hintNoReason
		} else {
			s.allowed[key] = true
		}
		return
	}
	switch parseNolint(c.Text) {
	case nolintCovers:
		s.allowed[key] = true
	case nolintBare:
		if s.hints[key] == "" {
			s.hints[key] = hintBareNolint
		}
	}
}

// check reports whether a finding at pos is suppressed and, when it is not,
// what to add to its message about a directive that does not count.
func (s *suppressor) check(pass *analysis.Pass, pos token.Pos) (suppressed bool, hint string) {
	p := pass.Fset.Position(pos)
	key := lineKey(p.Filename, p.Line)
	return s.allowed[key], s.hints[key]
}

func lineKey(file string, line int) string {
	return file + ":" + strconv.Itoa(line)
}

// parseAllow splits a //secmem:allow directive into its reason. The reason is
// the rest of the comment; a "//" in front of it, the habit from //nolint, is
// not part of it. //secmem:allowed is not the directive, and neither is
// // secmem:allow, which gofmt treats as prose.
func parseAllow(comment string) (reason string, ok bool) {
	rest, ok := strings.CutPrefix(comment, allowDirective)
	if !ok || (rest != "" && rest[0] != ' ' && rest[0] != '\t') {
		return "", false
	}
	rest = strings.TrimPrefix(strings.TrimSpace(rest), "//")
	return strings.TrimSpace(rest), true
}

// aloneOnLine reports whether only white space precedes pos on its line. If the
// source cannot be read the answer is no, which suppresses nothing further down.
func aloneOnLine(pass *analysis.Pass, pos token.Pos) bool {
	tf := pass.Fset.File(pos)
	src, err := pass.ReadFile(tf.Name())
	if err != nil {
		return false
	}
	end := tf.Offset(pos)
	start := tf.Offset(tf.LineStart(tf.PositionFor(pos, false).Line))
	return end <= len(src) && strings.TrimSpace(string(src[start:end])) == ""
}

type nolintKind int

const (
	nolintOther  nolintKind = iota // no directive, or one that names other linters
	nolintBare                     // no list
	nolintCovers                   // the list names secmem-lint or all
)

// parseNolint classifies a //nolint directive. The grammar is golangci-lint's:
// "nolint", optionally ":" and a comma-separated list of linters, then the end
// of the comment or white space and anything after it (conventionally
// "// explanation"). To golangci-lint a bare directive covers every linter. Here
// it covers nothing, because it was usually written about another tool's
// finding. //nolintfoo is not a directive.
func parseNolint(comment string) nolintKind {
	t := strings.TrimSpace(strings.TrimPrefix(comment, "//"))
	rest, ok := strings.CutPrefix(t, "nolint")
	if !ok {
		return nolintOther
	}
	if rest == "" || rest[0] == ' ' || rest[0] == '\t' {
		return nolintBare
	}
	list, ok := strings.CutPrefix(rest, ":")
	if !ok {
		return nolintOther // //nolintfoo
	}
	if i := strings.IndexAny(list, " \t"); i >= 0 {
		list = list[:i] // drop the trailing "// explanation"
	}
	for _, name := range strings.Split(list, ",") {
		switch name {
		case "secmem-lint", "all":
			return nolintCovers
		}
	}
	return nolintOther
}

// --- shared AST helpers ---

// rootIdent walks selector/index/slice/deref/paren chains down to the
// identifier they are rooted at, or nil if the expression is not rooted at a
// plain identifier.
func rootIdent(expr ast.Expr) *ast.Ident {
	for {
		switch e := expr.(type) {
		case *ast.Ident:
			return e
		case *ast.ParenExpr:
			expr = e.X
		case *ast.SelectorExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.SliceExpr:
			expr = e.X
		case *ast.StarExpr:
			expr = e.X
		default:
			return nil
		}
	}
}

// withinNode reports whether pos falls inside node's source range.
func withinNode(pos token.Pos, node ast.Node) bool {
	return pos >= node.Pos() && pos < node.End()
}

// report emits a finding with the shared secmem-lint prefix, unless its line is
// suppressed. The strict-mode checks, which run over the whole package rather
// than one closure, use it directly; the closure checks go through
// checker.report for deduplication.
func report(pass *analysis.Pass, sup *suppressor, pos token.Pos, msg string) {
	suppressed, hint := sup.check(pass, pos)
	if suppressed {
		return
	}
	pass.Report(analysis.Diagnostic{Pos: pos, Message: diagPrefix + msg + hint})
}

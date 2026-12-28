package secmemlint

import (
	"go/ast"
	"go/types"
	"regexp"
	"strings"

	"golang.org/x/tools/go/ast/inspector"
)

// The CopyOut check (E5). CopyOut copies the secret into memory the caller
// supplies. That is fine when the destination is another buffer's borrowed
// slice, and a leak when it is a slice or array the function made itself and
// never wipes: the copy then stays on the heap or the stack after the buffer
// is destroyed.
//
// Only a destination the analyzer can trace to such memory in the same
// function is reported. A parameter, a field, or a slice some other call
// returned is somebody else's memory and is left alone.
//
// Test files are left to strict mode. Reading a known value back to compare
// it is what a test does with CopyOut, and that value is not a secret.

// publicHint ends every E5 message. The analyzer cannot know that a value, such
// as a MAC that is about to be published, is not secret.
const publicHint = "; if the value is public, suppress this with //secmem:allow and the reason"

// wipeNameRE matches the names projects give their own wipe helpers.
var wipeNameRE = regexp.MustCompile(`(?i)^(secure|mem|must)?_?(wipe|zero|clear|scrub|erase)`) //nolint:gochecknoglobals // immutable.

func (c *checker) checkCopyOut(insp *inspector.Inspector) {
	insp.WithStack([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node, push bool, stack []ast.Node) bool {
		if !push {
			return true
		}
		call := n.(*ast.CallExpr)
		mc, ok := c.methodCallOf(call)
		if !ok || !isCopyOut(mc.method) || len(call.Args) != mc.shift+2 {
			return true
		}
		if c.skipsTestFile(call) {
			return true
		}
		dst := call.Args[mc.shift]
		v, local := c.localMemory(dst)
		if !local || (v != nil && c.wipedIn(outermostFunc(stack), v)) {
			return true
		}
		msg := "CopyOut copies the secret into a new slice that nothing can wipe; borrow the secret with WithBytes instead"
		if v != nil {
			msg = "CopyOut copies the secret into " + v.Name() + ", ordinary Go memory that this function never wipes; " +
				"borrow the secret with WithBytes instead, or add `defer secmem.SecureWipe(" + wipeArg(v) + ")`"
		}
		c.report(call.Pos(), msg+publicHint)
		return true
	})
}

// skipsTestFile reports whether n is in a _test.go file, which E5 leaves to
// strict mode.
func (c *checker) skipsTestFile(n ast.Node) bool {
	return !strict && strings.HasSuffix(c.pass.Fset.Position(n.Pos()).Filename, "_test.go")
}

func wipeArg(v *types.Var) string {
	if isArrayType(v.Type()) {
		return v.Name() + "[:]"
	}
	return v.Name()
}

// isCopyOut reports whether m is SecureBuffer.CopyOut, or a method of that
// name and shape on an interface.
func isCopyOut(m *types.Func) bool {
	if m.Pkg() == nil || m.Name() != "CopyOut" {
		return false
	}
	if m.Pkg().Path() == secmemPkg {
		return true
	}
	sig := m.Signature()
	return types.IsInterface(sig.Recv().Type()) &&
		sig.Params().Len() == 2 && isByteSliceType(sig.Params().At(0).Type()) &&
		sig.Results().Len() == 2 && isErrorType(sig.Results().At(1).Type())
}

// localMemory reports whether expr is memory allocated on the spot or held in
// a local variable that only ever holds such memory, and names the variable.
func (c *checker) localMemory(expr ast.Expr) (*types.Var, bool) {
	v := c.sliceVar(expr)
	if v == nil {
		return nil, c.allocates(expr)
	}
	if v.IsField() || v.Parent() == nil || v.Parent() == c.pass.Pkg.Scope() {
		return nil, false
	}
	if isArrayType(v.Type()) {
		return v, true
	}
	def := c.defs.vars[v]
	if def == nil || def.opaque != 0 {
		return nil, false
	}
	made := false
	for _, d := range def.defs {
		if d.tuple {
			return nil, false
		}
		switch {
		case c.allocates(d.expr):
			made = true
		case c.sliceVar(d.expr) == v:
		case c.pass.TypesInfo.Types[d.expr].IsNil():
		default:
			return nil, false
		}
	}
	return v, made
}

// allocates reports whether expr is a make, a literal, or an append to
// nothing.
func (c *checker) allocates(expr ast.Expr) bool {
	expr = unparen(expr)
	if s, ok := expr.(*ast.SliceExpr); ok {
		return c.allocates(s.X)
	}
	if c.pass.TypesInfo.Types[expr].IsNil() {
		return false
	}
	return freshValue(c.pass, expr, nil, func(types.Object) bool { return false })
}

// sliceVar follows slicing, conversions and single-assignment aliases to the
// variable whose memory expr is, or returns nil.
func (c *checker) sliceVar(expr ast.Expr) *types.Var {
	const maxSteps = 16 // var a, b []byte; a = b; b = a never ends
	var last *types.Var
	for range maxSteps {
		switch e := unparen(expr).(type) {
		case *ast.SliceExpr:
			expr = e.X
		case *ast.CallExpr:
			if tv, ok := c.pass.TypesInfo.Types[e.Fun]; !ok || !tv.IsType() || len(e.Args) != 1 ||
				!isByteSliceType(c.pass.TypesInfo.TypeOf(e.Args[0])) {
				return last
			}
			expr = e.Args[0]
		case *ast.Ident:
			v, ok := c.pass.TypesInfo.ObjectOf(e).(*types.Var)
			if !ok {
				return last
			}
			last = v
			def, ok := c.defs.singleDef(v)
			if !ok {
				return v
			}
			expr = def
		default:
			return last
		}
	}
	return last
}

// wipedIn reports whether fn wipes v's memory somewhere: with
// secmem.SecureWipe, with a constructor that wipes its input, with clear, with
// a function whose name says it wipes, or with a loop that stores zeros.
func (c *checker) wipedIn(fn ast.Node, v *types.Var) bool {
	if fn == nil {
		return false
	}
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if !c.wipesArgs(n) {
				break
			}
			for _, arg := range n.Args {
				if c.sliceVar(arg) == v {
					found = true
				}
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				ix, ok := unparen(l).(*ast.IndexExpr)
				if !ok || len(n.Lhs) != len(n.Rhs) || c.sliceVar(ix.X) != v {
					continue
				}
				if lit, ok := unparen(n.Rhs[i]).(*ast.BasicLit); ok && lit.Value == "0" {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

func (c *checker) wipesArgs(call *ast.CallExpr) bool {
	if builtinName(c.pass, call) == "clear" {
		return true
	}
	fun := unparen(call.Fun)
	if sel, ok := fun.(*ast.SelectorExpr); ok {
		fun = sel.Sel
	}
	id, ok := fun.(*ast.Ident)
	if !ok {
		return false
	}
	if wipeNameRE.MatchString(id.Name) {
		return true
	}
	fn, ok := c.pass.TypesInfo.Uses[id].(*types.Func)
	return ok && fn.Pkg() != nil && fn.Pkg().Path() == secmemPkg &&
		(fn.Name() == "NewBuffer" || fn.Name() == "NewSecret")
}

// outermostFunc returns the function declaration, or failing that the
// outermost literal, that encloses the node at the top of stack.
func outermostFunc(stack []ast.Node) ast.Node {
	for _, n := range stack {
		switch n.(type) {
		case *ast.FuncDecl, *ast.FuncLit:
			return n
		}
	}
	return nil
}

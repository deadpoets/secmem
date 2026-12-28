package secmemlint

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"regexp"

	"golang.org/x/tools/go/analysis"
)

// What counts as a wipe for E5.

// wipeNameRE matches the names projects give their own wipe helpers.
var wipeNameRE = regexp.MustCompile(`(?i)^(secure|mem|must|explicit)?_?(wipe|b?zero|clear|cleanse|scrub|erase)`) //nolint:gochecknoglobals // immutable.

// wipedIn reports whether fn wipes v's memory somewhere: with
// secmem.SecureWipe, with a constructor that wipes its input, with clear, with
// a function or method whose name says it wipes, or with a loop that stores
// zeros. appended is the append that wrote to v, or nil for any other copy: a
// deferred wipe that stands before it may miss its bytes. lost says that no
// variable took the append's result.
func (c *checker) wipedIn(fn ast.Node, v *types.Var, appended *ast.CallExpr, lost bool) bool {
	if fn == nil {
		return false
	}
	found := false
	// v never gets a length: a wipe has to reach past it.
	lost = lost && c.emptyAt(v, fn.End(), false)
	early := make(map[*ast.CallExpr]bool)
	var stack []ast.Node
	ast.Inspect(fn, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if found {
			return false
		}
		stack = append(stack, n)
		switch n := n.(type) {
		case *ast.DeferStmt:
			// A defer in another function literal runs when that one does.
			in := innermostFunc(stack)
			early[n.Call] = appended != nil && n.End() <= appended.Pos() && withinNode(appended.Pos(), in)
		case *ast.CallExpr:
			for _, x := range c.wipeOperands(n) {
				if c.sliceVar(x) == v && !c.endsAtZero(x) && (!lost || c.boundPastLen(x)) &&
					(!early[n] || c.earlyWipeCovers(x, v, appended, n.Pos())) {
					found = true
				}
			}
			if v == c.wipedByPointer(n) {
				found = true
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
		return true
	})
	return found
}

// innermostFunc returns the last function literal in stack, or the root.
func innermostFunc(stack []ast.Node) ast.Node {
	for i := len(stack) - 1; i > 0; i-- {
		if lit, ok := stack[i].(*ast.FuncLit); ok {
			return lit
		}
	}
	return stack[0]
}

// wipeOperands returns the values call wipes: its arguments, and the receiver
// of a wipe method that takes it by value. A by-value array is only a copy.
func (c *checker) wipeOperands(call *ast.CallExpr) []ast.Expr {
	if !c.wipesArgs(call) {
		return nil
	}
	sel, sig := c.methodOf(call)
	if sel == nil || sig.Params().Len() > 0 || isPointerType(sig.Recv().Type()) || isArrayType(sig.Recv().Type()) {
		return call.Args
	}
	return append([]ast.Expr{sel.X}, call.Args...)
}

// wipedByPointer returns the variable whose wipe method, declared on a
// pointer, call invokes. The method sees what the variable holds when it runs,
// also when it is deferred.
func (c *checker) wipedByPointer(call *ast.CallExpr) *types.Var {
	sel, sig := c.methodOf(call)
	if sel == nil || sig.Params().Len() > 0 || !isPointerType(sig.Recv().Type()) || !c.wipesArgs(call) {
		return nil
	}
	return c.sliceVar(sel.X)
}

// methodOf returns the selector and the signature of the method call invokes,
// or nil when call is not a method call.
func (c *checker) methodOf(call *ast.CallExpr) (*ast.SelectorExpr, *types.Signature) {
	sel, ok := unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, nil
	}
	s, ok := c.pass.TypesInfo.Selections[sel]
	if !ok || s.Kind() != types.MethodVal {
		return nil, nil
	}
	return sel, s.Obj().(*types.Func).Signature()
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

// --- a deferred wipe that stands before an append ---

// earlyWipeCovers reports whether a deferred wipe of x, a part of v, also
// clears the bytes that appended writes to v later. The defer statement
// evaluates x, so the wipe has the memory and the length v had there. When the
// source does not settle it, the answer is yes.
func (c *checker) earlyWipeCovers(x ast.Expr, v *types.Var, appended *ast.CallExpr, at token.Pos) bool {
	dst := appended.Args[0]
	if c.sliceVar(baseOfAppend(c.pass, dst)) == nil {
		return false // the append makes its own memory
	}
	if c.endsAtCap(x, v, at) {
		return !c.emptyAt(v, at, true)
	}
	if c.emptyAt(v, at, false) {
		return c.boundPastLen(x)
	}
	return !c.growsPast(dst, v, at)
}

// growsPast reports whether an append to dst writes after the length v had at
// the position at: dst is v itself, and v was not cut shorter in between.
func (c *checker) growsPast(dst ast.Expr, v *types.Var, at token.Pos) bool {
	if !c.keepsEnd(dst, v) {
		return false
	}
	if def := c.defs.vars[v]; def != nil {
		for _, d := range def.defs {
			if d.expr.Pos() > at && d.expr.End() < dst.Pos() && !c.keepsEnd(d.expr, v) {
				return false
			}
		}
	}
	return true
}

// keepsEnd reports whether expr is v, a part of it that ends where v ends, or
// an append to one of these.
func (c *checker) keepsEnd(expr ast.Expr, v *types.Var) bool {
	const maxSteps = 16
	for range maxSteps {
		switch e := unparen(expr).(type) {
		case *ast.SliceExpr:
			if e.High != nil {
				return false
			}
			expr = e.X
		case *ast.CallExpr:
			if !c.isConversion(e) && (builtinName(c.pass, e) != "append" || len(e.Args) == 0) {
				return false
			}
			expr = e.Args[0]
		case *ast.Ident:
			obj, ok := c.pass.TypesInfo.ObjectOf(e).(*types.Var)
			if !ok || obj == v {
				return ok
			}
			def, ok := c.defs.singleDef(obj)
			if !ok {
				return false
			}
			expr = def
		default:
			return false
		}
	}
	return false
}

// highBound follows conversions and single-assignment aliases from expr to a
// slice expression with an upper bound, and returns the bound.
func (c *checker) highBound(expr ast.Expr) ast.Expr {
	const maxSteps = 16
	for range maxSteps {
		switch e := unparen(expr).(type) {
		case *ast.SliceExpr:
			if e.High != nil {
				return e.High
			}
			expr = e.X
		case *ast.CallExpr:
			if !c.isConversion(e) {
				return nil
			}
			expr = e.Args[0]
		case *ast.Ident:
			v, ok := c.pass.TypesInfo.ObjectOf(e).(*types.Var)
			if !ok {
				return nil
			}
			def, ok := c.defs.singleDef(v)
			if !ok {
				return nil
			}
			expr = def
		default:
			return nil
		}
	}
	return nil
}

// endsAtZero reports whether expr is x[:0], which has no bytes to wipe.
func (c *checker) endsAtZero(expr ast.Expr) bool {
	high := c.highBound(expr)
	return high != nil && c.isZero(high)
}

// boundPastLen reports whether expr is x[:n] with an n other than 0 or a len
// call. On an empty x that reaches into the spare capacity.
func (c *checker) boundPastLen(expr ast.Expr) bool {
	high := c.highBound(expr)
	if high == nil || c.isZero(high) {
		return false
	}
	call, ok := unparen(high).(*ast.CallExpr)
	return !ok || builtinName(c.pass, call) != "len" || c.sliceVar(call.Args[0]) != c.sliceVar(expr)
}

// endsAtCap reports whether expr is x[:cap(x)], or x[:n] where v was made with
// the capacity n before the position at.
func (c *checker) endsAtCap(expr ast.Expr, v *types.Var, at token.Pos) bool {
	high := c.highBound(expr)
	if high == nil {
		return false
	}
	if call, ok := unparen(high).(*ast.CallExpr); ok && builtinName(c.pass, call) == "cap" {
		return true
	}
	for _, def := range c.defsBefore(v, at) {
		if call, ok := unparen(def.expr).(*ast.CallExpr); ok && builtinName(c.pass, call) == "make" &&
			len(call.Args) == 3 && types.ExprString(call.Args[2]) == types.ExprString(high) {
			return true
		}
	}
	return false
}

// emptyAt reports whether the slice v certainly has no length at the position
// at, or, with byCap, no capacity.
func (c *checker) emptyAt(v *types.Var, at token.Pos, byCap bool) bool {
	def := c.defs.vars[v]
	if def == nil || def.opaque != 0 || !isByteSliceType(v.Type()) {
		return false
	}
	for _, d := range c.defsBefore(v, at) {
		if d.tuple || !c.emptySlice(d.expr, byCap) {
			return false
		}
	}
	return true
}

func (c *checker) defsBefore(v *types.Var, at token.Pos) []valueDef {
	var before []valueDef
	if def := c.defs.vars[v]; def != nil {
		for _, d := range def.defs {
			if d.expr.End() <= at {
				before = append(before, d)
			}
		}
	}
	return before
}

func (c *checker) emptySlice(expr ast.Expr, byCap bool) bool {
	expr = unparen(expr)
	if c.pass.TypesInfo.Types[expr].IsNil() {
		return true
	}
	switch e := expr.(type) {
	case *ast.CompositeLit:
		return len(e.Elts) == 0
	case *ast.SliceExpr:
		return !byCap && c.endsAtZero(e)
	case *ast.CallExpr:
		if c.isConversion(e) {
			return c.emptySlice(e.Args[0], byCap)
		}
		if builtinName(c.pass, e) != "make" || len(e.Args) < 2 {
			return false
		}
		size := e.Args[1]
		if byCap {
			size = e.Args[len(e.Args)-1]
		}
		return c.isZero(size)
	}
	return false
}

func (c *checker) isConversion(call *ast.CallExpr) bool {
	tv, ok := c.pass.TypesInfo.Types[call.Fun]
	return ok && tv.IsType() && len(call.Args) == 1
}

func (c *checker) isZero(expr ast.Expr) bool {
	val := c.pass.TypesInfo.Types[expr].Value
	return val != nil && val.Kind() == constant.Int && constant.Sign(val) == 0
}

// baseOfAppend returns what the innermost of nested appends appends to, or
// expr itself when it is no append.
func baseOfAppend(pass *analysis.Pass, expr ast.Expr) ast.Expr {
	for {
		call, ok := unparen(expr).(*ast.CallExpr)
		if !ok || builtinName(pass, call) != "append" || len(call.Args) == 0 {
			return expr
		}
		expr = call.Args[0]
	}
}

package secmemlint

import (
	"go/ast"
	"go/types"
)

// The other half of E5: a copy or append inside a borrow into memory the
// closure made itself and never wipes. The bytes do not leave the closure as
// the escape checks mean it, but they stay on the heap or the stack after the
// buffer is destroyed, as they do when CopyOut makes the copy.
//
// Only a slice or array held in a local variable, or in none, is followed. A
// copy into a field or an element, one made byte by byte in a loop, and one made
// by a conversion to an array are not.

// localCopy is one copy or append of borrowed bytes into local memory.
type localCopy struct {
	call *ast.CallExpr
	name string       // "copy" or "append"
	vars []*types.Var // the variables whose memory may hold the copy
	lost bool         // the result of the append is in no variable
}

// recordCopy notes call if it copies borrowed bytes into memory made inside the
// closure. It decides only where the copy is; reportUnwipedCopies decides the
// rest once every escape is known.
func (s *escapeScan) recordCopy(call *ast.CallExpr, stack []ast.Node) {
	c := s.c
	name := builtinName(c.pass, call)
	if (name != "copy" && name != "append") || len(call.Args) < 2 || c.skipsTestFile(call) {
		return
	}
	dst := call.Args[0]
	if !isByteSliceType(c.pass.TypesInfo.TypeOf(dst)) || !s.anyTainted(call.Args[1:]) || !s.inner(dst) {
		return
	}
	cp := localCopy{call: call, name: name}
	base := baseOfAppend(c.pass, dst)
	if v := c.sliceVar(base); v != nil {
		if s.acc.params[v] || s.acc.otherBorrowed[v] || s.aliasOfBorrowed(v, 0) {
			return // secure memory
		}
		if def := c.defs.vars[v]; name == "copy" && !isArrayType(v.Type()) && def != nil && len(def.defs) == 0 {
			return // a slice that is always nil: nothing is copied
		}
		cp.vars = append(cp.vars, v)
	} else if !c.allocates(base) {
		return
	}
	if name == "append" {
		held, ok := s.appendResult(stack)
		if !ok {
			return
		}
		cp.lost = held == nil
		if held != nil {
			cp.vars = append([]*types.Var{held}, cp.vars...)
		}
	}
	s.copies = append(s.copies, cp)
}

// appendResult finds where the result of the append at the top of stack goes:
// into a local variable, or into no variable (nil). It reports false when the
// copy is reported or wiped elsewhere, or goes where it cannot be followed.
func (s *escapeScan) appendResult(stack []ast.Node) (*types.Var, bool) {
	c := s.c
	for i := len(stack) - 1; i > 0; i-- {
		expr, _ := stack[i].(ast.Expr)
		switch parent := stack[i-1].(type) {
		case *ast.ParenExpr, *ast.SliceExpr:
			continue
		case *ast.AssignStmt:
			return s.assignedVar(parent.Lhs, parent.Rhs, expr)
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(parent.Names))
			for j, name := range parent.Names {
				lhs[j] = name
			}
			return s.assignedVar(lhs, parent.Values, expr)
		case *ast.CallExpr:
			if tv, ok := c.pass.TypesInfo.Types[parent.Fun]; ok && tv.IsType() {
				if !isByteSliceType(tv.Type) {
					return nil, false // string(x) is reported; others are not followed
				}
				continue
			}
			if builtinName(c.pass, parent) == "append" && parent.Args[0] == expr {
				if s.anyTainted(parent.Args[1:]) {
					return nil, false // reported at the outer append
				}
				continue
			}
			if _, reason := c.sinkFor(parent); reason != "" || c.wipesArgs(parent) {
				return nil, false
			}
			if i >= 2 {
				if _, ok := stack[i-2].(*ast.GoStmt); ok {
					return nil, false // reported as handed to a goroutine
				}
			}
			return nil, true
		default:
			return nil, false
		}
	}
	return nil, false
}

// assignedVar returns the local variable that expr, one of rhs, is assigned
// to, or nil for the blank identifier.
func (s *escapeScan) assignedVar(lhs, rhs []ast.Expr, expr ast.Expr) (*types.Var, bool) {
	if len(lhs) != len(rhs) {
		return nil, false
	}
	for i, r := range rhs {
		if r != expr {
			continue
		}
		id, ok := unparen(lhs[i]).(*ast.Ident)
		if !ok {
			return nil, false
		}
		if id.Name == "_" {
			return nil, true
		}
		v, ok := s.c.pass.TypesInfo.ObjectOf(id).(*types.Var)
		if !ok || !s.isLocal(v) || s.acc.params[v] || s.acc.otherBorrowed[v] || s.aliasOfBorrowed(v, 0) {
			return nil, false
		}
		return v, true
	}
	return nil, false
}

// markEscaped notes the tainted variables in exprs, whose escape is reported.
func (s *escapeScan) markEscaped(exprs ...ast.Expr) bool {
	changed := false
	mark := func(obj types.Object) {
		if !s.escaped[obj] {
			s.escaped[obj] = true
			changed = true
		}
	}
	for _, expr := range exprs {
		ast.Inspect(expr, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				if obj := s.c.pass.TypesInfo.ObjectOf(id); obj != nil && s.taint[obj] {
					mark(obj)
					if v := s.c.sliceVar(id); v != nil {
						mark(v)
					}
				}
			}
			return true
		})
	}
	return changed
}

// reportUnwipedCopies reports the copies into local memory that nothing in the
// closure wipes. A copy that also escapes is reported once, at the escape:
// whoever receives it has to wipe it.
func (s *escapeScan) reportUnwipedCopies() {
	if len(s.copies) == 0 {
		return
	}
	// What was stored in an escaping variable escapes with it.
	for changed := len(s.escaped) > 0; changed; {
		changed = false
		ast.Inspect(s.acc.body, func(n ast.Node) bool {
			if st, ok := n.(*ast.AssignStmt); ok {
				forPairs(st.Lhs, st.Rhs, func(l, r ast.Expr, i int) {
					root := rootIdent(l)
					if root != nil && s.escaped[s.c.pass.TypesInfo.ObjectOf(root)] && s.taintedResult(r, i) && s.markEscaped(r) {
						changed = true
					}
				})
			}
			return true
		})
	}
copies:
	for _, cp := range s.copies {
		var appended *ast.CallExpr
		if cp.name == "append" {
			appended = cp.call
		}
		for _, v := range cp.vars {
			if s.escaped[v] || s.c.wipedIn(s.acc.node, v, appended, cp.lost) {
				continue copies
			}
		}
		msg := cp.name + "() copies borrowed secret bytes into a new slice that nothing wipes; use the borrowed slice itself"
		if len(cp.vars) > 0 {
			v := cp.vars[0]
			wipe := "secmem.SecureWipe(" + wipeArg(v) + ")"
			if cp.lost && !isArrayType(v.Type()) {
				// v keeps its length: only its capacity covers the bytes.
				wipe = "secmem.SecureWipe(" + v.Name() + "[:cap(" + v.Name() + ")])"
			} else if appended != nil {
				// A plain defer would wipe only the length v has at that point.
				wipe = "func() { " + wipe + " }()"
			}
			msg = cp.name + "() copies borrowed secret bytes into " + v.Name() + ", ordinary Go memory that this closure never wipes; " +
				"use the borrowed slice itself, or add `defer " + wipe + "`"
		}
		s.c.report(cp.call.Pos(), msg+publicHint)
	}
}

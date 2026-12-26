package secmem

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"strings"
	"testing"
)

// TestVecClearControl_IsScrubMinusTheClear pins the vector-clear proof's
// control to the code it is a control for. The functions in
// scrub_vecclear_control_test.go are hand-written copies of Scrub's legacy body
// with one line left out, and a copy drifts: an extra call, a reordered
// defer, a different pin, and the control measures some other exit sequence
// while still reporting "residue survives". The two cannot share a helper —
// the whole point of the window is that nothing runs between fn's return and
// the clear — so this test compares their source instead. scrubHere, less the
// direct clearRegisters call (the line under test), must print identically to
// scrubHereNoClear; and Scrub, less the nil guard (the control is never handed
// nil) and the Goexit backstop (a no-op on the paths the proof measures), to
// legacyWindowNoClear, which calls scrubHereNoClear where Scrub calls
// scrubHeld. The line under test is clearRegisters, which clears the vector
// and the general-purpose registers, so the same control serves both register
// proofs. Comments are not compared; statements are.
func TestVecClearControl_IsScrubMinusTheClear(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	const legacy, control = "scrub_legacy.go", "scrub_vecclear_control_test.go"

	var here []ast.Stmt
	clears := 0
	for _, st := range funcBody(t, fset, legacy, "scrubHere").List {
		if isCallTo(st, "clearRegisters") {
			clears++
			continue
		}
		here = append(here, st)
	}
	if clears != 1 {
		t.Fatalf("scrubHere calls clearRegisters %d times; the pin removes exactly one", clears)
	}
	want, got := printStmts(t, fset, here), printStmts(t, fset, funcBody(t, fset, control, "scrubHereNoClear").List)
	if want != got {
		t.Errorf("scrubHereNoClear has drifted from scrubHere minus the clear; the proof's control no longer replicates the window it controls for.\n--- scrubHere, less the clear:\n%s\n--- scrubHereNoClear:\n%s", want, got)
	}

	var window []ast.Stmt
	removedNilGuard := false
	for _, st := range funcBody(t, fset, legacy, "Scrub").List {
		if !removedNilGuard && isNilGuard(fset, st) {
			removedNilGuard = true
			continue
		}
		if mentionsScrubExit(fset, st) {
			// The Goexit backstop (var exit scrubExit / defer
			// exit.goexitBackstop() / exit.done = true) is a no-op on the
			// return and panic paths the proof measures, and it clears the
			// vector file itself on the Goexit path, so the control leaves
			// it out rather than carry a second clear-free copy of it.
			continue
		}
		window = append(window, st)
	}
	if !removedNilGuard {
		t.Fatal("Scrub's body no longer opens with the `if fn == nil { return }` guard this pin removes; update the pin with the control")
	}
	want = strings.Replace(printStmts(t, fset, window), "scrubHeld(", "scrubHereNoClear(", 1)
	got = printStmts(t, fset, funcBody(t, fset, control, "legacyWindowNoClear").List)
	if want != got {
		t.Errorf("legacyWindowNoClear has drifted from Scrub.\n--- Scrub, less the nil guard and the backstop:\n%s\n--- legacyWindowNoClear:\n%s", want, got)
	}
}

// funcBody parses file (no comments, so none are compared) and returns the
// body of the named top-level function.
func funcBody(t *testing.T, fset *token.FileSet, file, name string) *ast.BlockStmt {
	t.Helper()
	f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
	if err != nil {
		skipIfLockRefused(t, err)
		t.Fatalf("parse %s: %v", file, err)
	}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == name {
			if fn.Body == nil {
				t.Fatalf("%s: %s has no body", file, name)
			}
			return fn.Body
		}
	}
	t.Fatalf("%s: no top-level func %s", file, name)
	return nil
}

// isNilGuard matches `if fn == nil { return }`.
func isNilGuard(fset *token.FileSet, st ast.Stmt) bool {
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, st); err != nil {
		return false
	}
	return strings.Join(strings.Fields(b.String()), " ") == "if fn == nil { return }"
}

// isCallTo matches the expression statement `name()`.
func isCallTo(st ast.Stmt, name string) bool {
	es, ok := st.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	return ok && id.Name == name && len(call.Args) == 0
}

// mentionsScrubExit matches the three statements of the Goexit backstop: the
// scrubExit declaration, its deferred method call, and the done flag.
func mentionsScrubExit(fset *token.FileSet, st ast.Stmt) bool {
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, st); err != nil {
		return false
	}
	src := b.String()
	return strings.Contains(src, "scrubExit") || strings.Contains(src, "exit.")
}

// printStmts renders statements one per line, position-independent.
func printStmts(t *testing.T, fset *token.FileSet, stmts []ast.Stmt) string {
	t.Helper()
	var out strings.Builder
	for _, st := range stmts {
		var b bytes.Buffer
		if err := printer.Fprint(&b, fset, st); err != nil {
			skipIfLockRefused(t, err)
			t.Fatalf("print: %v", err)
		}
		out.WriteString(strings.TrimSpace(b.String()))
		out.WriteByte('\n')
	}
	return out.String()
}

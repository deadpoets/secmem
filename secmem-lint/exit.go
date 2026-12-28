package secmemlint

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"sort"
	"strings"

	"golang.org/x/tools/go/analysis/passes/ctrlflow"
	"golang.org/x/tools/go/cfg"
	"golang.org/x/tools/go/types/typeutil"
)

// The process-exit check (L2). os.Exit, and everything built on it such as
// log.Fatal, ends the process at once: deferred calls do not run, so a
// `defer key.Destroy()` that is waiting never wipes the key.
//
// The check walks each function's control-flow graph and carries the set of
// secrets that still need a Destroy. Default mode reports an exit only while a
// Destroy the author deferred is waiting. Strict mode also reports secrets
// with no deferred Destroy, and exits inside function literals that run at a
// time the analyzer cannot know.
//
// An explicit Destroy, or a call to secmem.WipeAllSecrets, on the way to the
// exit clears the set. A panic is not an exit: deferred calls run. Neither is
// t.Fatal, which ends the goroutine with runtime.Goexit.

// exitFuncs are the package-level functions that end the process, keyed
// "import/path.Func".
var exitFuncs = func() map[string]bool { //nolint:gochecknoglobals // immutable lookup table.
	m := map[string]bool{
		"os.Exit":                                true,
		"syscall.Exit":                           true,
		"golang.org/x/sys/unix.Exit":             true,
		"golang.org/x/sys/windows.ExitProcess":   true,
		"github.com/sirupsen/logrus.Exit":        true,
		"github.com/sirupsen/logrus.Logger.Exit": true,
	}
	fatal := map[string][]string{
		"log":                               {"Fatal", "Fatalf", "Fatalln"},
		"log.Logger":                        {"Fatal", "Fatalf", "Fatalln"},
		"github.com/sirupsen/logrus":        {"Fatal", "Fatalf", "Fatalln"},
		"github.com/sirupsen/logrus.Logger": {"Fatal", "Fatalf", "Fatalln"},
		"github.com/sirupsen/logrus.Entry":  {"Fatal", "Fatalf", "Fatalln"},
		"go.uber.org/zap.Logger":            {"Fatal"},
		"go.uber.org/zap.SugaredLogger":     {"Fatal", "Fatalf", "Fatalln", "Fatalw"},
		"k8s.io/klog/v2":                    {"Fatal", "Fatalf", "Fatalln", "FatalDepth", "Exit", "Exitf", "Exitln", "ExitDepth"},
	}
	for prefix, names := range fatal {
		for _, name := range names {
			m[prefix+"."+name] = true
		}
	}
	return m
}()

// endsProcess marks an exported function or method that always ends the
// process, without calling secmem.WipeAllSecrets first. It is a fact, so a
// project's own cli.Fatal is recognised in the packages that import it.
type endsProcess struct{}

func (*endsProcess) AFact() {}

func (*endsProcess) String() string { return "endsProcess" }

// pendingWipe is one secret that still needs a Destroy.
type pendingWipe struct {
	name     string       // as written, for the message
	deferred bool         // a deferred call will do it, if the function returns
	err      types.Object // the error returned with it: while that is not nil, there is no secret
	pos      token.Pos
}

// pendingSet maps an identity (see identity) to the pending wipe.
type pendingSet map[string]pendingWipe

// exitHelper is what a function of this package does that matters to a caller
// with pending wipes.
type exitHelper struct {
	exits    bool             // can end the process with no WipeAllSecrets first
	always   bool             // ... and never returns
	wipesAll bool             // calls secmem.WipeAllSecrets
	destroys [][]types.Object // receivers it calls Destroy on
}

type exitCheck struct {
	c       *checker
	cfgs    *ctrlflow.CFGs
	decls   map[*types.Func]*ast.FuncDecl // functions and methods
	helpers map[ast.Node]*exitHelper      // by *ast.FuncDecl or *ast.FuncLit
}

// exitScan is one walk over one function body.
type exitScan struct {
	x      *exitCheck
	borrow bool // inside a borrowing closure, where WipeAllSecrets would deadlock
	later  bool // a literal that may run at any time
	report bool
}

func (c *checker) checkProcessExits() {
	cfgs, ok := c.pass.ResultOf[ctrlflow.Analyzer].(*ctrlflow.CFGs)
	if !ok {
		return
	}
	x := &exitCheck{
		c: c, cfgs: cfgs,
		decls:   make(map[*types.Func]*ast.FuncDecl),
		helpers: make(map[ast.Node]*exitHelper),
	}
	var fns []*types.Func // in source order
	for _, f := range c.pass.Files {
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Body != nil {
				if fn, ok := c.pass.TypesInfo.Defs[fd.Name].(*types.Func); ok {
					x.decls[fn] = fd
					fns = append(fns, fn)
				}
			}
		}
	}
	for _, fn := range fns {
		if fn.Exported() && x.helper(x.decls[fn]).always {
			c.pass.ExportObjectFact(fn, new(endsProcess))
		}
	}
	for _, f := range c.pass.Files {
		for _, decl := range f.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok {
				if fd.Body != nil {
					(&exitScan{x: x}).run(x.cfgs.FuncDecl(fd), nil)
				}
				continue
			}
			// Literals in package variables, such as a cobra command's Run.
			s := &exitScan{x: x, report: true}
			s.literals(decl, nil)
		}
	}
}

// --- what a call does ---

// isExitCall reports whether call itself ends the process, and its name.
func (x *exitCheck) isExitCall(call *ast.CallExpr) (string, bool) {
	fn := typeutil.StaticCallee(x.c.pass.TypesInfo, call)
	if fn == nil || fn.Pkg() == nil {
		return "", false
	}
	key := fn.Pkg().Path() + "."
	if recv := fn.Signature().Recv(); recv != nil {
		key = namedTypeKey(recv.Type()) + "."
	}
	if !exitFuncs[key+fn.Name()] {
		return "", false
	}
	return exprName(call.Fun), true
}

// exits reports whether call ends the process, or can, without wiping first,
// and says how for the message.
func (x *exitCheck) exits(call *ast.CallExpr) (string, bool) {
	if name, ok := x.isExitCall(call); ok {
		return name + " ends the process", true
	}
	name := exprName(call.Fun)
	if h := x.helperOf(call); h != nil {
		switch {
		case h.always:
			return name + " ends the process", true
		case h.exits:
			return name + " can end the process", true
		}
		return "", false
	}
	fn := typeutil.StaticCallee(x.c.pass.TypesInfo, call)
	if fn != nil && fn.Pkg() != x.c.pass.Pkg && x.c.pass.ImportObjectFact(fn, new(endsProcess)) {
		return name + " ends the process", true
	}
	return "", false
}

// isWipeAll reports whether call is secmem.WipeAllSecrets().
func (x *exitCheck) isWipeAll(call *ast.CallExpr) bool {
	fn := typeutil.StaticCallee(x.c.pass.TypesInfo, call)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == secmemPkg &&
		fn.Name() == "WipeAllSecrets" && fn.Signature().Recv() == nil
}

// destroyCall resolves a call that wipes one secret: Destroy on any secmem or
// secmem-crypto type, or Release on an arena slot.
func (x *exitCheck) destroyCall(call *ast.CallExpr) (methodCall, bool) {
	mc, ok := x.c.methodCallOf(call)
	if !ok || !isLibraryPackage(mc.method.Pkg()) {
		return methodCall{}, false
	}
	switch mc.method.Name() {
	case "Destroy":
		return mc, true
	case "Release":
		return mc, namedTypeKey(mc.method.Signature().Recv().Type()) == secmemPkg+".ArenaSlot"
	}
	return methodCall{}, false
}

func isLibraryPackage(pkg *types.Package) bool {
	return pkg != nil && (pkg.Path() == secmemPkg || pkg.Path() == cryptoPkg)
}

// calleeBody returns the declaration or literal a call runs, when it is in
// this package: a function, a method, a literal called on the spot, or a
// local variable bound once to a literal.
func (x *exitCheck) calleeBody(call *ast.CallExpr) ast.Node {
	fun := unparen(call.Fun)
	if lit, ok := fun.(*ast.FuncLit); ok {
		return lit
	}
	if id, ok := fun.(*ast.Ident); ok {
		if v, ok := x.c.pass.TypesInfo.Uses[id].(*types.Var); ok {
			if def, ok := x.c.defs.singleDef(v); ok {
				if lit, ok := unparen(def).(*ast.FuncLit); ok {
					return lit
				}
			}
			return nil
		}
	}
	if fn := typeutil.StaticCallee(x.c.pass.TypesInfo, call); fn != nil {
		if fd := x.decls[fn.Origin()]; fd != nil {
			return fd
		}
	}
	return nil
}

func (x *exitCheck) helperOf(call *ast.CallExpr) *exitHelper {
	node := x.calleeBody(call)
	if node == nil {
		return nil
	}
	return x.helper(node)
}

// helper summarises a function of this package. It looks at the function's
// own calls and, through the ones that never return, at what those do:
// fatal(err) counts wherever it is wrapped, but a function that merely calls
// something that can exit does not.
func (x *exitCheck) helper(node ast.Node) *exitHelper {
	if h := x.helpers[node]; h != nil {
		return h
	}
	h := &exitHelper{}
	x.helpers[node] = h // also breaks recursion
	graph := x.graph(node)
	if graph == nil {
		return h
	}
	// wiped[b]: WipeAllSecrets has run on every path into b.
	wiped := map[*cfg.Block]bool{graph.Blocks[0]: false}
	for queue := []*cfg.Block{graph.Blocks[0]}; len(queue) > 0; {
		b := queue[0]
		queue = queue[1:]
		done := wiped[b]
		for _, n := range b.Nodes {
			if _, ok := n.(*ast.DeferStmt); ok {
				continue // runs only if the function returns
			}
			for _, call := range callsIn(n) {
				if x.isWipeAll(call) {
					done = true
				}
				if done || h.exits {
					continue
				}
				if _, ok := x.isExitCall(call); ok {
					h.exits = true
				} else if inner := x.helperOf(call); inner != nil && inner.always {
					h.exits = true
				}
			}
		}
		for _, succ := range b.Succs {
			if was, seen := wiped[succ]; !seen || (was && !done) {
				wiped[succ] = done
				queue = append(queue, succ)
			}
		}
	}
	h.always = h.exits && graph.NoReturn()
	ast.Inspect(node, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if x.isWipeAll(call) {
				h.wipesAll = true
			}
			if mc, ok := x.destroyCall(call); ok {
				if key, ok := x.c.receiverKeyOf(mc); ok {
					h.destroys = append(h.destroys, key)
				}
			}
		}
		return true
	})
	return h
}

func (x *exitCheck) graph(node ast.Node) *cfg.CFG {
	switch n := node.(type) {
	case *ast.FuncDecl:
		return x.cfgs.FuncDecl(n)
	case *ast.FuncLit:
		return x.cfgs.FuncLit(n)
	}
	return nil
}

// destroyedBy returns the identities the helper called by call destroys, seen
// from the caller: a parameter or receiver of the helper is replaced by what
// the caller passed for it.
func (x *exitCheck) destroyedBy(call *ast.CallExpr, h *exitHelper) []string {
	bound := make(map[types.Object]ast.Expr)
	args := call.Args
	switch node := x.calleeBody(call).(type) {
	case *ast.FuncLit:
		x.bindParams(bound, node.Type.Params, args)
	case *ast.FuncDecl:
		if node.Recv != nil {
			if mc, ok := x.c.methodCallOf(call); ok && mc.recv != nil {
				x.bindParams(bound, node.Recv, []ast.Expr{mc.recv})
				args = args[mc.shift:]
			}
		}
		x.bindParams(bound, node.Type.Params, args)
	}
	var out []string
	for _, key := range h.destroys {
		if arg, ok := bound[key[0]]; ok {
			base, ok := x.c.receiverKey(arg, 0)
			if !ok {
				continue
			}
			key = append(base[:len(base):len(base)], key[1:]...)
		}
		out = append(out, identity(key))
	}
	return out
}

func (x *exitCheck) bindParams(bound map[types.Object]ast.Expr, params *ast.FieldList, args []ast.Expr) {
	if params == nil {
		return
	}
	i := 0
	for _, field := range params.List {
		if len(field.Names) == 0 {
			i++
		}
		for _, name := range field.Names {
			if i < len(args) {
				if obj := x.c.pass.TypesInfo.Defs[name]; obj != nil {
					bound[obj] = args[i]
				}
			}
			i++
		}
	}
}

// identity turns a receiver's object chain into a map key.
func identity(key []types.Object) string {
	var b strings.Builder
	for _, obj := range key {
		fmt.Fprintf(&b, "%p.", obj)
	}
	return b.String()
}

// wipeAllIdentity stands for a deferred secmem.WipeAllSecrets().
const wipeAllIdentity = "all"

// --- the walk ---

// run iterates to a fixpoint over the graph, then walks it once more to
// report.
func (s *exitScan) run(graph *cfg.CFG, entry pendingSet) {
	if graph == nil {
		return
	}
	in := map[*cfg.Block]pendingSet{graph.Blocks[0]: entry}
	s.report = false
	for queue := []*cfg.Block{graph.Blocks[0]}; len(queue) > 0; {
		b := queue[0]
		queue = queue[1:]
		out := s.block(b, in[b])
		for i, succ := range b.Succs {
			old, seen := in[succ]
			next, changed := merge(old, s.edge(b, i, out))
			if !seen || changed {
				in[succ] = next
				queue = append(queue, succ)
			}
		}
	}
	s.report = true
	for _, b := range graph.Blocks {
		if set, ok := in[b]; ok {
			s.block(b, set)
		}
	}
}

// merge returns the union of two sets: a secret pending on any path in is
// pending. changed reports whether it differs from old.
func merge(old, add pendingSet) (pendingSet, bool) {
	out := maps.Clone(old)
	changed := false
	for key, w := range add {
		was, ok := old[key]
		if ok {
			merged := was
			merged.deferred = was.deferred || w.deferred
			if was.err != w.err {
				merged.err = nil
			}
			if merged == was {
				continue
			}
			w = merged
		}
		if out == nil {
			out = make(pendingSet)
		}
		out[key] = w
		changed = true
	}
	return out, changed
}

// edge drops what a branch rules out: on the error side of `err != nil` the
// secret returned with err does not exist, and on the nil side of `x == nil`
// neither does x.
func (s *exitScan) edge(b *cfg.Block, i int, set pendingSet) pendingSet {
	if len(b.Succs) != 2 || len(b.Nodes) == 0 || len(set) == 0 {
		return set
	}
	cond, ok := b.Nodes[len(b.Nodes)-1].(*ast.BinaryExpr)
	if !ok || (cond.Op != token.EQL && cond.Op != token.NEQ) {
		return set
	}
	info := s.x.c.pass.TypesInfo
	operand := cond.X
	switch {
	case info.Types[cond.Y].IsNil():
	case info.Types[cond.X].IsNil():
		operand = cond.Y
	default:
		return set
	}
	isNil := (cond.Op == token.EQL) == (i == 0)
	out := maps.Clone(set)
	if isNil {
		if key, ok := s.x.c.receiverKey(operand, 0); ok {
			delete(out, identity(key))
		}
		return out
	}
	if id, ok := unparen(operand).(*ast.Ident); ok {
		obj := info.ObjectOf(id)
		maps.DeleteFunc(out, func(_ string, w pendingWipe) bool { return obj != nil && w.err == obj })
	}
	return out
}

// block applies every node of a block to a copy of set.
func (s *exitScan) block(b *cfg.Block, set pendingSet) pendingSet {
	out := maps.Clone(set)
	if out == nil {
		out = make(pendingSet)
	}
	for _, n := range b.Nodes {
		s.node(n, out)
	}
	return out
}

func (s *exitScan) node(n ast.Node, set pendingSet) {
	switch n := n.(type) {
	case *ast.DeferStmt:
		for _, arg := range n.Call.Args {
			s.calls(arg, set)
		}
		if s.report {
			// A deferred literal runs before the calls deferred earlier,
			// which are the ones in set, and after the ones deferred later.
			if lit, ok := unparen(n.Call.Fun).(*ast.FuncLit); ok {
				s.enter(lit, set, s.borrow, s.later)
			} else {
				s.exit(n.Call, set)
			}
		}
		s.addDeferred(n.Call, set)
	case *ast.GoStmt:
		for _, arg := range n.Call.Args {
			s.calls(arg, set)
		}
		if s.report {
			async := *s
			async.later = true
			if lit, ok := unparen(n.Call.Fun).(*ast.FuncLit); ok {
				async.enterLater(lit, set)
			} else if strict {
				async.exit(n.Call, set)
			}
		}
		s.handOff(n, set)
	default:
		s.calls(n, set)
		s.handOff(n, set)
		s.define(n, set)
	}
}

// calls applies the calls under n in evaluation order, and enters its
// function literals.
func (s *exitScan) calls(n ast.Node, set pendingSet) {
	if s.report {
		s.literals(n, set)
	}
	for _, call := range callsIn(n) {
		if s.report {
			s.exit(call, set)
		}
		s.destroy(call, set)
	}
}

// destroy removes what call wipes from set.
func (s *exitScan) destroy(call *ast.CallExpr, set pendingSet) {
	if s.x.isWipeAll(call) {
		clear(set)
		return
	}
	if mc, ok := s.x.destroyCall(call); ok {
		if key, ok := s.x.c.receiverKeyOf(mc); ok {
			delete(set, identity(key))
		}
		return
	}
	h := s.x.helperOf(call)
	if h == nil {
		for _, lit := range s.x.syncLiterals(call) {
			for _, key := range s.x.helper(lit).destroys {
				delete(set, identity(key))
			}
		}
		return
	}
	if h.wipesAll {
		clear(set)
		return
	}
	for _, key := range s.x.destroyedBy(call, h) {
		delete(set, key)
	}
}

// addDeferred records the wipes a deferred call will do.
func (s *exitScan) addDeferred(call *ast.CallExpr, set pendingSet) {
	add := func(key, name string) {
		w := set[key]
		w.deferred, w.name, w.pos = true, name, call.Pos()
		set[key] = w
	}
	if s.x.isWipeAll(call) {
		add(wipeAllIdentity, exprName(call.Fun))
		return
	}
	if mc, ok := s.x.destroyCall(call); ok {
		if key, ok := s.x.c.receiverKeyOf(mc); ok {
			add(identity(key), exprName(call.Fun))
		}
		return
	}
	h := s.x.helperOf(call)
	if h == nil {
		return
	}
	lit, isLit := unparen(call.Fun).(*ast.FuncLit)
	if !isLit {
		for _, key := range s.x.destroyedBy(call, h) {
			add(key, exprName(call.Fun))
		}
		if h.wipesAll {
			add(wipeAllIdentity, exprName(call.Fun))
		}
		return
	}
	// defer func() { _ = key.Destroy() }(): name the calls inside.
	ast.Inspect(lit.Body, func(n ast.Node) bool {
		inner, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if s.x.isWipeAll(inner) {
			add(wipeAllIdentity, exprName(inner.Fun))
		} else if mc, ok := s.x.destroyCall(inner); ok {
			if key, ok := s.x.c.receiverKeyOf(mc); ok {
				add(identity(key), exprName(inner.Fun))
			}
		}
		return true
	})
}

// define records a secret a library call returned, and forgets the link
// between a secret and an error variable that has been assigned again.
func (s *exitScan) define(n ast.Node, set pendingSet) {
	var lhs, rhs []ast.Expr
	switch n := n.(type) {
	case *ast.AssignStmt:
		lhs, rhs = n.Lhs, n.Rhs
	case *ast.ValueSpec:
		for _, name := range n.Names {
			lhs = append(lhs, name)
		}
		rhs = n.Values
	default:
		return
	}
	info := s.x.c.pass.TypesInfo
	var errObj types.Object
	for _, l := range lhs {
		id, ok := l.(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		obj := info.ObjectOf(id)
		if obj == nil {
			continue
		}
		if isErrorType(obj.Type()) {
			errObj = obj
		}
		for key, w := range set {
			if w.err == obj {
				w.err = nil
				set[key] = w
			}
		}
		// A new value: whatever was pending under this name is not this one.
		if w, ok := set[identity([]types.Object{obj})]; ok && !w.deferred {
			delete(set, identity([]types.Object{obj}))
		}
	}
	if len(rhs) != 1 {
		return
	}
	call, ok := unparen(rhs[0]).(*ast.CallExpr)
	if !ok || !isLibraryCall(s.x.c.pass, call) {
		return
	}
	for _, l := range lhs {
		id, ok := l.(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		obj := info.ObjectOf(id)
		if obj == nil || !isOwnedResource(obj.Type()) {
			continue
		}
		key := identity([]types.Object{obj})
		w := set[key]
		w.err, w.name, w.pos = errObj, id.Name, id.Pos()
		set[key] = w
	}
}

// handOff drops a secret that has no deferred Destroy once it is used as
// anything but a method receiver, an argument of a library call or an operand
// of a comparison: someone else may own it from there on.
func (s *exitScan) handOff(n ast.Node, set pendingSet) {
	if len(set) == 0 {
		return
	}
	info := s.x.c.pass.TypesInfo
	kept := make(map[*ast.Ident]bool)
	keep := func(e ast.Expr) {
		if id, ok := unparen(e).(*ast.Ident); ok {
			kept[id] = true
		}
	}
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			keep(n.X)
		case *ast.BinaryExpr:
			keep(n.X)
			keep(n.Y)
		case *ast.AssignStmt:
			for _, l := range n.Lhs {
				keep(l)
			}
		case *ast.CallExpr:
			if isLibraryCall(s.x.c.pass, n) {
				for _, arg := range n.Args {
					keep(arg)
				}
			}
		case *ast.Ident:
			obj := info.Uses[n]
			if obj == nil || kept[n] {
				return true
			}
			key := identity([]types.Object{obj})
			if w, ok := set[key]; ok && !w.deferred {
				delete(set, key)
			}
		}
		return true
	})
}

// --- function literals ---

// syncLiterals returns the literals among call's arguments that the callee
// runs before it returns: those given to a function or method of the
// libraries (WithBytes, Scrub, Scope) or to a borrowing wrapper.
func (x *exitCheck) syncLiterals(call *ast.CallExpr) []*ast.FuncLit {
	_, wrapper := x.c.wrapperCall(call)
	if _, status := x.c.borrowCallee(call); !wrapper && status != resolved && !isLibraryCall(x.c.pass, call) {
		return nil
	}
	var out []*ast.FuncLit
	for _, arg := range call.Args {
		if lit, ok := unparen(arg).(*ast.FuncLit); ok {
			out = append(out, lit)
		}
	}
	return out
}

// literals walks the outermost function literals under n, each with what is
// pending when it runs.
func (s *exitScan) literals(n ast.Node, set pendingSet) {
	sync := make(map[*ast.FuncLit]bool)
	borrow := make(map[*ast.FuncLit]bool)
	named := make(map[*ast.FuncLit]bool)
	scope := make(map[*ast.FuncLit]bool)
	bind := func(lhs, rhs ast.Expr, _ int) {
		if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
			if lit, ok := unparen(rhs).(*ast.FuncLit); ok {
				named[lit] = true
			}
		}
	}
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			forPairs(n.Lhs, n.Rhs, bind)
		case *ast.ValueSpec:
			for i, v := range n.Values {
				if i < len(n.Names) {
					bind(n.Names[i], v, -1)
				}
			}
		case *ast.CallExpr:
			if lit, ok := unparen(n.Fun).(*ast.FuncLit); ok {
				sync[lit] = true
			}
			_, status := s.x.c.borrowCallee(n)
			for _, lit := range s.x.syncLiterals(n) {
				sync[lit] = true
				borrow[lit] = status == resolved
				scope[lit] = s.x.isScope(n)
			}
		case *ast.FuncLit:
			switch {
			case sync[n]:
				in := set
				if scope[n] {
					in = s.withScopeParam(n, set)
				}
				s.enter(n, in, s.borrow || borrow[n], s.later)
			case named[n]:
				// Called by name: each call is checked where it is made.
				s.enter(n, nil, false, false)
			default:
				s.enterLater(n, set)
			}
			return false
		}
		return true
	})
}

// isScope reports whether call is secmem.Scope or secmem.ScopeWith.
func (x *exitCheck) isScope(call *ast.CallExpr) bool {
	fn := typeutil.StaticCallee(x.c.pass.TypesInfo, call)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == secmemPkg &&
		(fn.Name() == "Scope" || fn.Name() == "ScopeWith")
}

// withScopeParam adds the buffer Scope and ScopeWith lend their literal: they
// destroy it with a deferred call of their own.
func (s *exitScan) withScopeParam(lit *ast.FuncLit, set pendingSet) pendingSet {
	for _, field := range lit.Type.Params.List {
		for _, name := range field.Names {
			obj := s.x.c.pass.TypesInfo.Defs[name]
			if obj == nil || name.Name == "_" || !isOwnedResource(obj.Type()) {
				continue
			}
			set = maps.Clone(set)
			if set == nil {
				set = make(pendingSet)
			}
			set[identity([]types.Object{obj})] = pendingWipe{name: name.Name + ".Destroy", deferred: true, pos: name.Pos()}
		}
	}
	return set
}

func (s *exitScan) enter(lit *ast.FuncLit, set pendingSet, borrow, later bool) {
	(&exitScan{x: s.x, borrow: borrow, later: later}).run(s.x.cfgs.FuncLit(lit), set)
}

// enterLater walks a literal that runs at an unknown time: a goroutine, a
// handler, a callback of some other package. What is pending around it counts
// only in strict mode; what the literal itself defers always counts.
func (s *exitScan) enterLater(lit *ast.FuncLit, set pendingSet) {
	if !strict || len(set) == 0 {
		s.enter(lit, nil, false, false)
		return
	}
	s.enter(lit, set, false, true)
}

// --- reporting ---

func (s *exitScan) exit(call *ast.CallExpr, set pendingSet) {
	if len(set) == 0 {
		return
	}
	if _, ok := unparen(call.Fun).(*ast.FuncLit); ok {
		return // its body is walked in place
	}
	how, ok := s.x.exits(call)
	if !ok {
		return
	}
	var deferred, live []pendingWipe
	for _, w := range set {
		if w.deferred {
			deferred = append(deferred, w)
		} else {
			live = append(live, w)
		}
	}
	var what string
	switch {
	case len(deferred) > 0:
		what = " without running the deferred " + nameList(deferred, "()")
	case strict:
		what = " before " + nameList(live, ".Destroy()")
	default:
		return
	}
	fix := "return an error and exit after this function returns, or call secmem.WipeAllSecrets first"
	if s.later {
		what += " if it runs before the function around it returns"
		fix = "let that function return and exit after it, or call secmem.WipeAllSecrets first"
	}
	if s.borrow {
		fix = "return an error from the closure and exit after the function returns (secmem.WipeAllSecrets would deadlock inside the borrow)"
	}
	s.x.c.report(call.Pos(), how+what+", so the secret is not wiped; "+fix)
}

// nameList names one or two pending wipes in source order, and counts the
// rest.
func nameList(ws []pendingWipe, suffix string) string {
	sort.Slice(ws, func(i, j int) bool {
		if ws[i].pos != ws[j].pos {
			return ws[i].pos < ws[j].pos
		}
		return ws[i].name < ws[j].name
	})
	switch len(ws) {
	case 1:
		return ws[0].name + suffix
	case 2:
		return ws[0].name + suffix + " and " + ws[1].name + suffix
	}
	return fmt.Sprintf("%s%s and %d more", ws[0].name, suffix, len(ws)-1)
}

// exprName renders a callee for a message: log.Fatal, s.key.Destroy.
func exprName(e ast.Expr) string { return types.ExprString(unparen(e)) }

// callsIn returns the calls under n in evaluation order (arguments before the
// call), without entering function literals.
func callsIn(n ast.Node) []*ast.CallExpr {
	var calls []*ast.CallExpr
	var stack []ast.Node
	ast.Inspect(n, func(n ast.Node) bool {
		if n == nil {
			if call, ok := stack[len(stack)-1].(*ast.CallExpr); ok {
				calls = append(calls, call)
			}
			stack = stack[:len(stack)-1]
			return true
		}
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		stack = append(stack, n)
		return true
	})
	return calls
}

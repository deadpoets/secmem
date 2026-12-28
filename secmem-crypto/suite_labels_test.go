package secmemcrypto

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// noSuite lists the exported types and functions that need no "Suite:" line,
// each with the reason.
var noSuite = map[string]string{
	"Argon2Mode":                 "a parameter of Argon2Into",
	"Argon2Params":               "a parameter of Argon2Into",
	"PKCS8KDF":                   "its constants have the line",
	"PKCS8PassphraseParams":      "holds a PKCS8KDF",
	"Signer":                     "the types that implement it have the line",
	"DecapsulationKey":           "the types that implement it have the line",
	"Option":                     "no algorithm",
	"BufferOptions":              "no algorithm",
	"AllowHeapTransients":        "no algorithm",
	"AllowOutsideFIPSModule":     "no algorithm",
	"GenerateDicewarePassphrase": "random words, no algorithm of a suite",
}

var suiteLine = regexp.MustCompile(`(?m)^Suite: (CNSA [12]\.0|not CNSA|set by the)\b.*\.$`)

// TestSuiteLabels: every exported type and function that uses an algorithm says
// in one line whether CNSA 2.0 has it. A constructor is covered by its type.
func TestSuiteLabels(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	labelled, seen := 0, map[string]bool{}
	check := func(name string, doc *ast.CommentGroup) {
		if !ast.IsExported(name) {
			return
		}
		seen[name] = true
		has := suiteLine.MatchString(doc.Text())
		_, exempt := noSuite[name]
		switch {
		case has && exempt:
			t.Errorf("%s has a Suite line and is on the list of those without", name)
		case has:
			labelled++
		case !exempt:
			t.Errorf("%s has no line \"Suite: …\" in its documentation (docs/cnsa.md says which to use)", name)
		}
	}
	fset := token.NewFileSet()
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && !isConstructor(d) {
					check(d.Name.Name, d.Doc)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						doc := s.Doc
						if doc == nil {
							doc = d.Doc
						}
						check(s.Name.Name, doc)
					case *ast.ValueSpec:
						switch n := s.Names[0].Name; n {
						case "PKCS8PBKDF2", "PKCS8Scrypt", "PKCS8PBKDF2SHA512":
							check(n, s.Doc)
						}
					}
				}
			}
		}
	}
	for name := range noSuite {
		if !seen[name] {
			t.Errorf("%s is on the list of those without a Suite line and does not exist", name)
		}
	}
	if labelled < 30 {
		t.Errorf("found %d labels, want at least 30: is the test still reading the package?", labelled)
	}
}

// isConstructor reports whether d is a New or Generate function that returns a
// pointer to one of this package's types.
func isConstructor(d *ast.FuncDecl) bool {
	n := d.Name.Name
	if !strings.HasPrefix(n, "New") && !strings.HasPrefix(n, "Generate") || d.Type.Results == nil {
		return false
	}
	star, ok := d.Type.Results.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	_, local := star.X.(*ast.Ident)
	return local
}

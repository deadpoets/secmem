package secmemlint

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"
)

func TestCNSA20(t *testing.T) {
	t.Setenv("GOWORK", "off")
	setFlag(t, "cnsa20")
	analysistest.Run(t, analysistest.TestData(), Analyzer, "cnsa20")
}

// TestCNSA20Off: the check reports nothing unless it is asked for, and -strict
// does not ask for it.
func TestCNSA20Off(t *testing.T) {
	t.Setenv("GOWORK", "off")
	analysistest.Run(t, analysistest.TestData(), Analyzer, "cnsa20off")
	setFlag(t, "strict")
	analysistest.Run(t, analysistest.TestData(), Analyzer, "cnsa20off")
}

func setFlag(t *testing.T, name string) {
	t.Helper()
	if err := Analyzer.Flags.Set(name, "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = Analyzer.Flags.Set(name, "false") })
}

// TestCNSATableIsWellFormed: every rule says exactly one thing, and no finding
// says more about an algorithm than whether it is on the list.
func TestCNSATableIsWellFormed(t *testing.T) {
	texts := []string{ecdsaUnknownCurve, rsaUnknownSize}
	for _, key := range sortedKeys(cnsaRules) {
		r := cnsaRules[key]
		set := 0
		for _, ok := range []bool{r.found != "", r.judge != nil, r.listed, r.skip != ""} {
			if ok {
				set++
			}
		}
		if set != 1 {
			t.Errorf("%s: %d of found, judge, listed and skip are set, want 1", key, set)
		}
		texts = append(texts, r.found, r.use)
	}
	for _, m := range []map[string]string{cnsaKDFs, cnsaCurves, cnsaMLDSA} {
		for _, key := range sortedKeys(m) {
			texts = append(texts, m[key])
		}
	}
	for _, text := range texts {
		for _, word := range []string{"deprecated", "insecure", "complian"} {
			if strings.Contains(strings.ToLower(text), word) {
				t.Errorf("%q contains %q", text, word)
			}
		}
	}
}

// TestCNSATableCoversSiblingSources fails for an exported secmem-crypto
// function, a method that takes a passphrase, or a PKCS8KDF constant that the
// -cnsa20 tables do not classify, and for a table entry or a replacement that
// secmem-crypto does not have. The sources are parsed, not imported, as in
// TestLockTablesCoverSiblingSources.
func TestCNSATableCoversSiblingSources(t *testing.T) {
	dir := filepath.Join("..", "secmem-crypto")
	if !declaresModule(filepath.Join(dir, "go.mod"), cryptoPkg) {
		t.Skip("NOT CHECKED: the secmem-crypto sources are not next to this module, so nothing shows that cnsaRules is complete")
	}
	funcs, kdfs := cnsaSubjects(t, dir)
	if len(funcs) == 0 || len(kdfs) == 0 {
		t.Fatalf("found %d functions and %d PKCS8KDF constants in %s", len(funcs), len(kdfs), dir)
	}

	for _, name := range sortedKeys(funcs) {
		if _, ok := cnsaRules[name]; !ok {
			t.Errorf("secmem-crypto's %s is not in cnsaRules: add its finding, or listed or skip", name)
		}
	}
	for _, name := range sortedKeys(cnsaRules) {
		if !funcs[name] {
			t.Errorf("cnsaRules lists %s, which secmem-crypto does not declare", name)
		}
	}
	for _, name := range sortedKeys(kdfs) {
		if _, ok := cnsaKDFs[name]; !ok {
			t.Errorf("the PKCS8KDF constant %s is not in cnsaKDFs", name)
		}
	}
	for _, name := range sortedKeys(cnsaKDFs) {
		if !kdfs[name] {
			t.Errorf("cnsaKDFs lists %s, which secmem-crypto does not declare", name)
		}
	}

	funcName := regexp.MustCompile(`\b(Generate|New|Parse|Encapsulate|HMAC|HKDF|PKCS)[A-Z0-9]\w+`)
	for _, key := range sortedKeys(cnsaRules) {
		for _, name := range funcName.FindAllString(cnsaRules[key].use, -1) {
			if !funcs[name] && !kdfs[name] {
				t.Errorf("the replacement for %s names %s, which secmem-crypto does not declare", key, name)
			}
		}
	}
}

// cnsaSubjects lists what the tables must classify in the package in dir: its
// exported functions, its methods with a passphrase in their name (as
// Type.Method), and its constants of type PKCS8KDF.
func cnsaSubjects(t *testing.T, dir string) (funcs, kdfs map[string]bool) {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	funcs, kdfs = make(map[string]bool), make(map[string]bool)
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil {
					funcs[d.Name.Name] = true
				} else if strings.Contains(d.Name.Name, "Passphrase") {
					recv, _ := baseTypeName(d.Recv.List[0].Type)
					funcs[recv+"."+d.Name.Name] = true
				}
			case *ast.GenDecl:
				if d.Tok == token.CONST {
					addTypedConsts(kdfs, d, "PKCS8KDF")
				}
			}
		}
	}
	return funcs, kdfs
}

// addTypedConsts adds the exported constants of the named type that d declares,
// also those that repeat the type implicitly.
func addTypedConsts(out map[string]bool, d *ast.GenDecl, typeName string) {
	typed := false
	for _, spec := range d.Specs {
		vs := spec.(*ast.ValueSpec)
		if vs.Type != nil || len(vs.Values) != 0 {
			id, ok := vs.Type.(*ast.Ident)
			typed = ok && id.Name == typeName
		}
		for _, name := range vs.Names {
			if typed && name.IsExported() {
				out[name.Name] = true
			}
		}
	}
}

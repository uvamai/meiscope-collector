package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	module      = "github.com/uvamai/meiscope-collector/"
	thisCommand = module + "cmd/meiscope-collector"
	submitPath  = module + "internal/submit"
	privacyPath = module + "internal/privacy"
)

// waysOut is every function that hands observations to a client of the core or
// writes them as a batch, with the entries of senders and dryRuns that go
// through it. A new one fails TestEveryWayOutIsKnown until it is here with a
// test.
var waysOut = map[string][]string{
	"cmd/meiscope-collector directSink.Enqueue": {"adapter without a buffer"},
	"cmd/meiscope-collector submitTo":           {"probes of a scope file", "probes of the service"},
	"cmd/meiscope-collector pollOnce":           {"ct-poll", "CT of the service"},
	"internal/buffer Stream.flush":              {"adapter with a buffer"},
	"cmd/meiscope-collector newProbeSchedule":   {"dry run: probes of a scope file"},
	"cmd/meiscope-collector ctDryRun":           {"dry run: ct-poll", "dry run: ct-poll --out"},
	"cmd/meiscope-collector adapterCycle":       {"dry run: adapter run"},
}

// code is what outlets finds in one package.
type code struct {
	ways    []string // functions that send or print observations
	clients int      // clients of the core that are made with a modeSource
	full    []string // files that name the mode that sends names as they are
	wrong   []string // what no code may do
}

// noPackages is an Importer that knows only the names of packages. That is
// enough: modeSource is declared where it is used, and the rest is found by
// import path.
type noPackages struct{}

func (noPackages) Import(p string) (*types.Package, error) {
	pkg := types.NewPackage(p, path.Base(p))
	pkg.MarkComplete()
	return pkg, nil
}

// outlets reads the package dir (its path in the module) through its syntax
// tree, so that another name for an import or a function value hides nothing.
func outlets(dir string, fset *token.FileSet, files []*ast.File) (c code) {
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Defs: map[*ast.Ident]types.Object{}}
	conf := types.Config{Importer: noPackages{}, Error: func(error) {}} // most names of other packages are unknown
	_, _ = conf.Check(module+dir, fset, files, info)
	for _, f := range files {
		name := path.Base(filepath.ToSlash(fset.Position(f.Pos()).Filename))
		for _, i := range f.Imports {
			if p, _ := strconv.Unquote(i.Path.Value); i.Name != nil && i.Name.Name == "." && (p == submitPath || p == privacyPath) {
				c.wrong = append(c.wrong, name+": a dot import of "+p)
			}
		}
		for _, d := range f.Decls {
			in := dir + " " + funcName(d)
			made := map[ast.Expr]bool{} // the submit.New of a call that is right
			ast.Inspect(d, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.BasicLit:
					if n.Kind == token.STRING && strings.Contains(n.Value, "/v1/observations") {
						c.wrong = append(c.wrong, in+": the path that takes observations")
					}
				case *ast.CallExpr:
					if imported(info, n.Fun) == submitPath+".New" && len(n.Args) > 2 {
						switch types.TypeString(info.TypeOf(n.Args[2]), nil) {
						case thisCommand + ".modeSource", "*" + thisCommand + ".dataMode":
							made[ast.Unparen(n.Fun)] = true
							c.clients++
						}
					}
				case *ast.Ident:
					if o := info.Uses[n]; o != nil && o.Pkg() != nil && o.Pkg().Path() == thisCommand && o.Name() == "writeDryRun" {
						c.ways = append(c.ways, in)
					}
				case *ast.SelectorExpr:
					switch imported(info, n) {
					case submitPath + ".New":
						if !made[n] {
							c.wrong = append(c.wrong, in+": a client whose gate is not a modeSource")
						}
					case submitPath + ".ObservationsPath":
						c.wrong = append(c.wrong, in+": the path that takes observations")
					case submitPath + ".ObservationBatch":
						if in != "cmd/meiscope-collector writeDryRun" {
							c.wrong = append(c.wrong, in+": a batch of its own")
						}
					case privacyPath + ".Full":
						c.full = append(c.full, dir+"/"+name)
					case "":
						if n.Sel.Name == "Submit" {
							c.ways = append(c.ways, in)
						}
					}
				}
				return true
			})
		}
	}
	return c
}

// imported returns "path.Name" when e is a name of another package.
func imported(info *types.Info, e ast.Expr) string {
	if s, ok := ast.Unparen(e).(*ast.SelectorExpr); ok {
		if x, ok := s.X.(*ast.Ident); ok {
			if p, ok := info.Uses[x].(*types.PkgName); ok {
				return p.Imported().Path() + "." + s.Sel.Name
			}
		}
	}
	return ""
}

func funcName(d ast.Decl) string {
	f, ok := d.(*ast.FuncDecl)
	if !ok {
		return "outside a function"
	}
	if f.Recv == nil {
		return f.Name.Name
	}
	t := f.Recv.List[0].Type
	if p, ok := t.(*ast.StarExpr); ok {
		t = p.X
	}
	return fmt.Sprintf("%s.%s", types.ExprString(t), f.Name.Name)
}

// TestEveryWayOutIsKnown: observations leave only through the functions in
// waysOut, each of which has a test with names in it; every client of the core
// asks the mode of the collector; and only the code that reads the mode names
// the one that sends names as they are.
func TestEveryWayOutIsKnown(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	packages := map[string][]*ast.File{}
	for _, top := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			dir, err := filepath.Rel(root, filepath.Dir(p))
			packages[filepath.ToSlash(dir)] = append(packages[filepath.ToSlash(dir)], f)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var all code
	for dir, files := range packages {
		switch dir {
		case "internal/submit", "internal/submit/submittest", "internal/enrol/enroltest":
			continue // the client itself, and the cores of the tests
		}
		c := outlets(dir, fset, files)
		all.ways, all.full, all.wrong = append(all.ways, c.ways...), append(all.full, c.full...), append(all.wrong, c.wrong...)
		all.clients += c.clients
	}
	for _, w := range all.wrong {
		t.Error(w)
	}
	if all.clients == 0 {
		t.Error("no client was found: this test looks at the wrong things")
	}
	slices.Sort(all.full)
	if f := slices.Compact(all.full); !slices.Equal(f, []string{"cmd/meiscope-collector/privacymode.go"}) {
		t.Errorf("privacy.Full is in %q", f)
	}
	slices.Sort(all.ways)
	if found, known := slices.Compact(all.ways), slices.Sorted(maps.Keys(waysOut)); !slices.Equal(found, known) {
		t.Errorf("observations leave through\n%q, known are\n%q", found, known)
	}
	var tested, tests []string
	for _, names := range waysOut {
		tested = append(tested, names...)
	}
	for name := range senders {
		tests = append(tests, name)
	}
	for name := range dryRuns {
		tests = append(tests, "dry run: "+name)
	}
	slices.Sort(tested)
	slices.Sort(tests)
	if !slices.Equal(tested, tests) {
		t.Errorf("waysOut names the tests\n%q, there are\n%q", tested, tests)
	}
}

// TestOutletsFindsWhatIsHidden: the reader of the syntax tree is not fooled by
// other spellings.
func TestOutletsFindsWhatIsHidden(t *testing.T) {
	const head = "package main\nimport (\n\ts \"" + submitPath + "\"\n\tp \"" + privacyPath + "\"\n)\ntype modeSource func() p.Policy\ntype yes struct{}\nfunc (yes) Check([]s.Observation) error { return nil }\nfunc writeDryRun() {}\n"
	for name, c := range map[string]struct {
		src  string
		want code
	}{
		"right":                    {`func f(m modeSource) { s.New("", nil, m) }`, code{clients: 1}},
		"a gate of its own":        {`func f(m yes) { s.New("", nil, m) }`, code{wrong: []string{"x f: a client whose gate is not a modeSource"}}},
		"another type of the mode": {`func f(m p.Policy) { s.New("", nil, m) }`, code{wrong: []string{"x f: a client whose gate is not a modeSource"}}},
		"New as a value":           {`func f(m modeSource) { n := s.New; n("", nil, m) }`, code{wrong: []string{"x f: a client whose gate is not a modeSource"}}},
		"New outside a function":   {`var n = s.New`, code{wrong: []string{"x outside a function: a client whose gate is not a modeSource"}}},
		"names as they are":        {`var full = p.Full`, code{full: []string{"x/x.go"}}},
		"a sender":                 {`type a struct{ c *s.Client }; func (x *a) g() { x.c.Submit(nil, nil) }`, code{ways: []string{"x a.g"}}},
		"Submit as a value":        {`func g(c *s.Client) any { return c.Submit }`, code{ways: []string{"x g"}}},
		"a dry run":                {`func g() { w := writeDryRun; w() }`, code{ways: []string{"x g"}}},
		"a batch":                  {`func g() any { return s.ObservationBatch{} }`, code{wrong: []string{"x g: a batch of its own"}}},
		"the path":                 {`func g() any { return s.ObservationsPath }`, code{wrong: []string{"x g: the path that takes observations"}}},
		"the path as text":         {`const u = "/collector/v1/observations"`, code{wrong: []string{"x outside a function: the path that takes observations"}}},
	} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", head+c.src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(name, err)
		}
		got := outlets("cmd/meiscope-collector", fset, []*ast.File{f})
		if strings.ReplaceAll(fmt.Sprint(got), "cmd/meiscope-collector", "x") != fmt.Sprint(c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

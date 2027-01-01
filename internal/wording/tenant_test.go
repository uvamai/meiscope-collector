// Package wording holds guard tests over the words people read. Everything
// the collector prints (errors, log lines, command help) and every page it
// ships is read by the customer's own staff, so none of it says "tenant":
// the word for a Meiscope account is "customer".
package wording

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// root is the repository root, seen from this package.
const root = "../.."

var (
	// tenantWord matches the stem anywhere, in any case: tenant, tenants,
	// tenancy, multi-tenancy, TenantAdmin.
	tenantWord = regexp.MustCompile(`(?i)tenan`)
	// tenant_id is the name of a setting or a field (Microsoft Entra's tenant
	// id for the Azure sources, the scope's tenant_id on the wire). It is
	// code, not a word, and is taken out before the check.
	fieldName = regexp.MustCompile(`\btenant_id\b`)
	// otherWords hold the letters of the stem without being the word:
	// "main-tenan-ce". Each is taken out before the check.
	otherWords = regexp.MustCompile(`(?i)\bmaintenance\b`)
)

// allowedText lists Go literals that keep the word, each with its reason.
var allowedText = map[string]string{
	"tenant_id is required (a tenant GUID or domain) for client_credentials": "Microsoft Entra's own word for the directory the Azure source signs in to",
}

// allowedLines lists lines of shipped pages that keep the word, per file,
// each with its reason.
var allowedLines = map[string]map[string]string{
	"docs/azure.md": {
		`  "settings": {"tenant_id": "<tenant GUID>", "client_id": "<app GUID>", "vaults": "kv-contoso-prod"},`: "Microsoft Entra's tenant GUID",
		"what must be re-recorded against a test tenant.":                                                       "a Microsoft Entra test tenant",
	},
}

// goDirs hold the code whose texts reach a person: the command, the
// internal packages and the probe.
var goDirs = []string{"cmd", "internal", "pkg"}

// pageDirs hold the pages, settings files and scripts shipped with the
// collector. api/ is left out: it is the core's contract, copied here
// unchanged, and its text is the core's.
var pageDirs = []string{"docs", "packaging", "deploy", "packs", "scripts"}

func hasWord(text string) bool {
	return tenantWord.MatchString(otherWords.ReplaceAllString(fieldName.ReplaceAllString(text, ""), ""))
}

// TestNoTenantInCollectorText: no string literal in the collector's code says
// "tenant". Comments and struct tags are not read by a customer and are not
// checked.
func TestNoTenantInCollectorText(t *testing.T) {
	seen := map[string]bool{}
	files := 0
	for _, dir := range goDirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			files++
			scanGo(t, path, seen)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Fatalf("only %d Go files were read: the walk did not find the code", files)
	}
	for text := range allowedText {
		if !seen[text] {
			t.Errorf("allowedText entry no longer used: %q", text)
		}
	}
}

func scanGo(t *testing.T, file string, seen map[string]bool) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.ImportSpec:
			return false
		case *ast.Field:
			// A struct field: its tag is a wire name. Literals inside a
			// function type's parameters do not exist, so nothing is lost.
			return false
		case *ast.BinaryExpr, *ast.BasicLit:
			// A text split into literals joined with + is read as one.
			text, ok := literalText(t, v.(ast.Expr))
			if !ok {
				return true
			}
			// The whole text is checked here, so its parts are not read again.
			if !hasWord(text) {
				return false
			}
			if _, ok := allowedText[text]; ok {
				seen[text] = true
				return false
			}
			t.Errorf("%s: text a customer reads says %q", fset.Position(v.Pos()), text)
			return false
		}
		return true
	})
}

// literalText is the text of a string literal, or of string literals joined
// with +; ok is false for anything else.
func literalText(t *testing.T, e ast.Expr) (string, bool) {
	t.Helper()
	switch v := e.(type) {
	case *ast.ParenExpr:
		return literalText(t, v.X)
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "", false
		}
		text, err := strconv.Unquote(v.Value)
		if err != nil {
			t.Fatal(err)
		}
		return text, true
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return "", false
		}
		x, okX := literalText(t, v.X)
		y, okY := literalText(t, v.Y)
		return x + y, okX && okY
	}
	return "", false
}

// TestNoTenantInShippedPages: the pages and files shipped with the collector
// do not say "tenant" either.
func TestNoTenantInShippedPages(t *testing.T) {
	var paths []string
	top, err := filepath.Glob(filepath.Join(root, "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, top...)
	for _, dir := range pageDirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				paths = append(paths, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(paths) < 10 {
		t.Fatalf("only %d pages were found: the walk did not find them", len(paths))
	}
	seen := map[string]bool{}
	for _, path := range paths {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			t.Fatal(err)
		}
		rel = filepath.ToSlash(rel)
		b, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.IndexByte(b, 0) >= 0 {
			continue // not text
		}
		for i, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
			if !hasWord(line) {
				continue
			}
			if _, ok := allowedLines[rel][line]; ok {
				seen[rel+"\x00"+line] = true
				continue
			}
			t.Errorf("%s:%d: a shipped page says %q", rel, i+1, line)
		}
	}
	for file, lines := range allowedLines {
		for line := range lines {
			if !seen[file+"\x00"+line] {
				t.Errorf("allowedLines entry no longer used: %s %q", file, line)
			}
		}
	}
}

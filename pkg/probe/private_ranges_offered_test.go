package probe

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestInternalAllowPrivateRangesNotOffered: no code of the program can replace
// the private ranges the internal allow list covers. The exported setter must
// not appear in any non-test source, and no non-test source outside the
// privateranges package may call the test setter SetForTest.
func TestInternalAllowPrivateRangesNotOffered(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			switch id.Name {
			case "SetInternalAllowPrivateRanges":
				t.Errorf("%s: the exported setter is back in the public package", path)
			case "SetForTest":
				if !strings.Contains(path, string(filepath.Separator)+"privateranges"+string(filepath.Separator)) {
					t.Errorf("%s: a non-test source calls privateranges.SetForTest", path)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

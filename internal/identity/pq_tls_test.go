package identity_test

import (
	"crypto/tls"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// The link to the core uses the hybrid post-quantum key exchange
// X25519MLKEM768, both at the first enrolment (pinned CA bundle) and after it
// (the stored identity). The server here either has no curve list, as the core
// has, or accepts the hybrid group only.
func TestCoreLinkNegotiatesHybridKeyExchange(t *testing.T) {
	ca := testpki.NewRoot(t, "core CA", time.Now())
	leaf, leafKey := ca.Issue(t, testpki.LeafTemplate("core.test", time.Now().Add(-time.Hour), 24*time.Hour, "127.0.0.1"))

	dir := filepath.Join(t.TempDir(), "state")
	key, cred := creds(t, ca, scopeKey(t, "k1"))
	if _, err := identity.Save(dir, "https://core.example", key, cred); err != nil {
		t.Fatal(err)
	}
	store, err := identity.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := egress.Transport(egress.Config{}, nil, egress.Options{PinnedOnly: true, PinnedPEM: []byte(testpki.PEM(ca.Cert))})
	if err != nil {
		t.Fatal(err)
	}
	clients := map[string]http.RoundTripper{
		"first enrolment": pinned,
		"enrolled":        store.Transport(pinned),
	}
	for server, curves := range map[string][]tls.CurveID{
		"server without a curve list": nil,
		"server with the hybrid only": {tls.X25519MLKEM768},
	} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{testpki.TLSCertificate(leaf, leafKey)}, CurvePreferences: curves}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		for name, rt := range clients {
			t.Run(name+", "+server, func(t *testing.T) {
				res, err := (&http.Client{Transport: rt, Timeout: 10 * time.Second}).Get(srv.URL)
				if err != nil {
					t.Fatal(err)
				}
				_ = res.Body.Close()
				if res.TLS == nil {
					t.Fatal("the answer did not come over TLS")
				}
				if res.TLS.CurveID != tls.X25519MLKEM768 {
					t.Errorf("key exchange = %v, want X25519MLKEM768", res.TLS.CurveID)
				}
			})
		}
	}
}

// A curve list that leaves the hybrid group out turns post-quantum key
// exchange off without any error, so the code of the core link sets none.
// The check walks the fixed list of folders below; a new package on the link
// has to be added to it.
// Scanning code is not covered: it has its own rules for targets.
func TestNoCurveListOnCoreLink(t *testing.T) {
	files := 0
	for _, root := range []string{"../egress", "../enrol", "../identity", "../submit", "../../cmd"} {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, p, nil, 0)
			if err != nil {
				return err
			}
			files++
			ast.Inspect(f, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == "CurvePreferences" {
					t.Errorf("%s: the link to the core must not set CurvePreferences", fset.Position(id.Pos()))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 20 {
		t.Fatalf("read only %d Go files: the walk does not see the program", files)
	}
}

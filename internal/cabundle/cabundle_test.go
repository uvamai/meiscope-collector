package cabundle_test

import (
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/cabundle"
	"github.com/uvamai/meiscope-collector/internal/testpki"
)

func TestCheck(t *testing.T) {
	now := time.Now()
	root := testpki.NewRoot(t, "bundle root", now)
	inter := root.NewIntermediate(t, "bundle intermediate", now)
	leaf, _ := root.Issue(t, testpki.LeafTemplate("core.test", now, time.Hour, "core.test"))
	key := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3}}))

	for name, b := range map[string]string{
		"one root":              testpki.PEM(root.Cert),
		"root and intermediate": testpki.PEM(root.Cert, inter.Cert) + "\n",
	} {
		if err := cabundle.Check([]byte(b)); err != nil {
			t.Errorf("%s refused: %v", name, err)
		}
	}
	for name, b := range map[string]string{
		"empty":         "",
		"blank":         " \n",
		"leaf":          testpki.PEM(leaf),
		"private key":   key,
		"root then key": testpki.PEM(root.Cert) + key,
		"stray text":    testpki.PEM(root.Cert) + "not pem\n",
		"bad DER":       string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}})),
	} {
		if err := cabundle.Check([]byte(b)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestBuiltInBundle checks the bundle this build embeds: CA certificates
// only, and the same SHA-256 as the reviewed pin file next to it. The
// release workflow runs it with MEISCOPE_REQUIRE_CA_BUNDLE=1, so a release
// without a bundle fails instead of shipping a collector that cannot enrol.
func TestBuiltInBundle(t *testing.T) {
	b := cabundle.PEM()
	if len(b) == 0 {
		if os.Getenv("MEISCOPE_REQUIRE_CA_BUNDLE") != "" {
			t.Fatal("this build carries no Meiscope CA bundle: commit internal/cabundle/meiscope-collector-ca.pem and its .sha256 pin (docs/install.md, \"The Meiscope CA bundle\")")
		}
		t.Skip("no built-in CA bundle yet")
	}
	if err := cabundle.Check(b); err != nil {
		t.Fatal(err)
	}
	pin, err := os.ReadFile("meiscope-collector-ca.pem.sha256")
	if err != nil {
		t.Fatalf("the bundle needs its pin file: %v", err)
	}
	want := cabundle.SHA256(b) + "  meiscope-collector-ca.pem"
	if got := strings.TrimSpace(string(pin)); got != want {
		t.Fatalf("pin file %q, bundle is %q", got, want)
	}
}

func TestPEMIsACopy(t *testing.T) {
	a := cabundle.PEM()
	if len(a) == 0 {
		t.Skip("no built-in CA bundle yet")
	}
	a[0] ^= 0xff
	if b := cabundle.PEM(); b[0] == a[0] {
		t.Fatal("PEM returned the embedded slice itself")
	}
}

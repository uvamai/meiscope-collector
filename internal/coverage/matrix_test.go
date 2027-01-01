package coverage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/scope"
)

// toBeWritten is the value of the "what it does not see" column until the docs
// pass fills it in: the collector's blind spots are documented in one batch,
// not guessed here.
const toBeWritten = "to be written"

// row is one entry of the coverage matrix: a place the collector reads
// certificates from, how it is found, and the test that proves it.
type row struct {
	protocol   string // scope protocol hint, for a listed endpoint; empty otherwise
	kind       string // observation target kind, or "—" when none is built
	place      string // what is read
	how        string // how it is found
	release    string // "current" or "not yet"
	proves     string // the test that proves it
	doesNotSee string // always toBeWritten
}

// matrix lists every kind of certificate or place the collector can read
// today, in the order they appear in the product. A listed endpoint has one
// row per STARTTLS protocol the probe supports; the others are the pollers and
// adapters.
var matrix = []row{
	{scope.ProtocolTLS, "host_port_sni", "listed endpoint, implicit TLS", "the probe dials the listed host and port and reads the served chain", "current", "TestProbeVerifiedChain", toBeWritten},
	{scope.ProtocolSMTPStartTLS, "host_port_sni", "listed endpoint, SMTP STARTTLS", "EHLO, then STARTTLS, then the TLS handshake", "current", "TestSTARTTLSSMTP", toBeWritten},
	{scope.ProtocolIMAPStartTLS, "host_port_sni", "listed endpoint, IMAP STARTTLS", "the STARTTLS command, then the TLS handshake", "current", "TestSTARTTLSIMAPAndPOP3", toBeWritten},
	{scope.ProtocolPOP3StartTLS, "host_port_sni", "listed endpoint, POP3 STARTTLS", "the STLS command, then the TLS handshake", "current", "TestSTARTTLSIMAPAndPOP3", toBeWritten},
	{scope.ProtocolLDAPStartTLS, "host_port_sni", "listed endpoint, LDAP StartTLS", "the StartTLS extended operation, then the TLS handshake", "current", "TestSTARTTLSLDAP", toBeWritten},
	{scope.ProtocolRDP, "host_port_sni", "listed endpoint, RDP", "the X.224 negotiation, then the TLS handshake", "current", "TestProtocolHandshakes", toBeWritten},
	{scope.ProtocolPostgres, "host_port_sni", "listed endpoint, PostgreSQL", "the SSLRequest, then the TLS handshake", "current", "TestProtocolHandshakes", toBeWritten},
	{scope.ProtocolMySQL, "host_port_sni", "listed endpoint, MySQL", "the SSLRequest, then the TLS handshake", "current", "TestProtocolHandshakes", toBeWritten},
	{scope.ProtocolMSSQL, "host_port_sni", "listed endpoint, MSSQL", "the TDS PRELOGIN, then the TLS handshake", "current", "TestProtocolHandshakes", toBeWritten},
	{"", "ct_log", "CT", "the poller reads public logs and search services for the customer's domains", "current", "TestObservationsSubmittedToFakeCore", toBeWritten},
	{"", "store", "osquery", "the adapter maps certificate rows to store targets", "current", "TestLogSinkRecordedLinux", toBeWritten},
	{"", "file", "file keystores", "the adapter maps keystore rows to file targets", "current", "TestFileMetadataAndEncryptedStoreFinding", toBeWritten},
	{"", "cloud_resource", "Azure", "the adapters read Key Vault, App Gateway, App Service, Entra and Defender", "current", "TestKeyVault", toBeWritten},
	{"", "—", "range search", "a search order is checked and refused; it is not switched on", "not yet", "TestSearchRefusedAfterChecksPass", toBeWritten},
	{"", "—", "AD CS upload", "a reserved credential; no upload is built", "not yet", "—", toBeWritten},
}

// TestCoverageMatrix: every protocol the probe supports is in the matrix, and
// each row is complete. It also writes the matrix as a text file under
// testdata, so the list can be read without running the test.
func TestCoverageMatrix(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range matrix {
		if r.protocol != "" {
			seen[r.protocol] = true
		}
		switch {
		case r.kind == "" || r.place == "" || r.how == "" || r.release == "":
			t.Errorf("row %q is incomplete: %+v", r.place, r)
		case r.release == "current" && r.proves == "":
			t.Errorf("row %q is current but names no test", r.place)
		case r.doesNotSee != toBeWritten:
			t.Errorf("row %q: the \"what it does not see\" column must stay %q, got %q", r.place, toBeWritten, r.doesNotSee)
		}
	}
	for _, p := range scope.Protocols {
		if !seen[p] {
			t.Errorf("protocol %q is missing from the coverage matrix", p)
		}
	}
	// The committed copy must match what the code renders, so a drift is seen
	// in review; regenerate with MEISCOPE_WRITE_MATRIX=1.
	path := filepath.Join("testdata", "coverage-matrix.txt")
	if os.Getenv("MEISCOPE_WRITE_MATRIX") == "1" {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(renderMatrix()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	committed, err := os.ReadFile(path) //nolint:gosec // G304: a fixed path under testdata
	if err != nil {
		t.Fatalf("the committed matrix cannot be read (regenerate with MEISCOPE_WRITE_MATRIX=1): %v", err)
	}
	if string(committed) != renderMatrix() {
		t.Error("the committed coverage matrix differs from the code: regenerate with MEISCOPE_WRITE_MATRIX=1 and review the change")
	}
}

// renderMatrix renders the matrix as a fixed-width text table.
func renderMatrix() string {
	header := []string{"kind", "place", "how found", "release", "test that proves it", "what it does not see"}
	widths := make([]int, len(header))
	rows := make([][]string, 0, len(matrix))
	for _, r := range matrix {
		rows = append(rows, []string{r.kind, r.place, r.how, r.release, r.proves, r.doesNotSee})
	}
	for i, h := range header {
		widths[i] = len(h)
	}
	for _, r := range rows {
		for i, c := range r {
			if len(c) > widths[i] {
				widths[i] = len(c)
			}
		}
	}
	var b strings.Builder
	writeLine := func(cells []string) {
		for i, c := range cells {
			if i > 0 {
				b.WriteString("  ")
			}
			b.WriteString(c)
			b.WriteString(strings.Repeat(" ", widths[i]-len(c)))
		}
		b.WriteString("\n")
	}
	writeLine(header)
	sep := make([]string, len(header))
	for i := range sep {
		sep[i] = strings.Repeat("-", widths[i])
	}
	writeLine(sep)
	for _, r := range rows {
		writeLine(r)
	}
	return b.String()
}

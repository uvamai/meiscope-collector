package probe

import (
	"bufio"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/testpki"
)

// cfgFor builds a TLS server config serving leaf signed by base.inter.
func cfgFor(base *pki, leaf *x509.Certificate, key crypto.Signer) *tls.Config {
	tc := testpki.TLSCertificate(leaf, key, base.inter.Cert)
	return &tls.Config{Certificates: []tls.Certificate{tc}, NextProtos: []string{"h2"}}
}

// ipv6TLS starts a TLS server on the IPv6 loopback and returns its port, or 0
// when IPv6 loopback is not available: then only the IPv6 row of the estate is
// left out, never the whole recall (the release gate, scripts/recall.sh, sets
// MEISCOPE_RECALL_STRICT=1 and fails instead).
func ipv6TLS(t *testing.T, cfg *tls.Config) int {
	t.Helper()
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		if os.Getenv("MEISCOPE_RECALL_STRICT") == "1" {
			t.Fatalf("IPv6 loopback not available, and the release gate needs it: %v", err)
		}
		t.Logf("IPv6 loopback not available, its row is left out: %v", err)
		return 0
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_ = tls.Server(c, cfg.Clone()).Handshake()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestSeededEstateRecall plants a closed estate of known servers and
// certificates — every supported protocol, a wildcard and a SAN leaf, an IPv6
// loopback server and one certificate on two ports — and reports the fraction
// the probe finds. The fixture is closed, so the recall must be 1.0.
func TestSeededEstateRecall(t *testing.T) {
	now := time.Now()
	base := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)

	wildLeaf, wildKey := base.inter.Issue(t, testpki.LeafTemplate("wild.example.test", now.Add(-time.Hour), 90*24*time.Hour, "*.example.test"))
	sanLeaf, sanKey := base.inter.Issue(t, testpki.LeafTemplate("www.example.test", now.Add(-time.Hour), 90*24*time.Hour, "www.example.test", "alt.example.test", "*.example.test"))

	type planted struct {
		name string
		run  func() (*Result, error)
	}
	var estate []planted
	seed := func(name string, run func() (*Result, error)) { estate = append(estate, planted{name, run}) }

	probeAt := func(host string, port int, sni, mode string) func() (*Result, error) {
		return func() (*Result, error) {
			return newProber(base.roots, now).Probe(context.Background(), Target{Host: host, Port: port, SNI: sni, StartTLS: mode})
		}
	}

	// Implicit TLS and the special leaves.
	s1 := startServer(t, tlsCfg(t, base, base.inter.Cert), nil)
	seed("implicit TLS", probeAt("127.0.0.1", s1.port(), "www.example.test", StartTLSNone))
	s2 := startServer(t, cfgFor(base, wildLeaf, wildKey), nil)
	seed("wildcard", probeAt("127.0.0.1", s2.port(), "www.example.test", StartTLSNone))
	s3 := startServer(t, cfgFor(base, sanLeaf, sanKey), nil)
	seed("SAN", probeAt("127.0.0.1", s3.port(), "alt.example.test", StartTLSNone))
	if p6 := ipv6TLS(t, tlsCfg(t, base, base.inter.Cert)); p6 != 0 {
		seed("IPv6 loopback", probeAt("::1", p6, "www.example.test", StartTLSNone))
	}

	// One certificate on two ports.
	s4a := startServer(t, tlsCfg(t, base, base.inter.Cert), nil)
	s4b := startServer(t, tlsCfg(t, base, base.inter.Cert), nil)
	seed("two ports (a)", probeAt("127.0.0.1", s4a.port(), "www.example.test", StartTLSNone))
	seed("two ports (b)", probeAt("127.0.0.1", s4b.port(), "www.example.test", StartTLSNone))

	imapFake := func(s *server, c net.Conn, br *bufio.Reader) bool {
		_, _ = io.WriteString(c, "* OK IMAP4rev1 ready\r\n")
		readCmd(s, br)
		_, _ = io.WriteString(c, "* CAPABILITY IMAP4rev1\r\na1 OK begin TLS\r\n")
		return true
	}
	pop3Fake := func(s *server, c net.Conn, br *bufio.Reader) bool {
		_, _ = io.WriteString(c, "+OK POP3 ready\r\n")
		readCmd(s, br)
		_, _ = io.WriteString(c, "+OK begin TLS\r\n")
		return true
	}

	// The STARTTLS and pre-TLS negotiation protocols.
	s5 := startServer(t, tlsCfg(t, base, base.inter.Cert), smtpFake(true, "220 go ahead\r\n"))
	seed("SMTP STARTTLS", probeAt("127.0.0.1", s5.port(), "www.example.test", StartTLSSMTP))
	s6 := startServer(t, tlsCfg(t, base, base.inter.Cert), imapFake)
	seed("IMAP STARTTLS", probeAt("127.0.0.1", s6.port(), "www.example.test", StartTLSIMAP))
	s7 := startServer(t, tlsCfg(t, base, base.inter.Cert), pop3Fake)
	seed("POP3 STARTTLS", probeAt("127.0.0.1", s7.port(), "www.example.test", StartTLSPOP3))
	s8 := startServer(t, tlsCfg(t, base, base.inter.Cert), ldapFake(0, nil))
	seed("LDAP StartTLS", probeAt("127.0.0.1", s8.port(), "www.example.test", StartTLSLDAP))
	s9 := startServer(t, tlsCfg(t, base, base.inter.Cert), rdpFake(rdpNeg(rdpNegRsp, 1)))
	seed("RDP", probeAt("127.0.0.1", s9.port(), "www.example.test", StartTLSRDP))
	s10 := startServer(t, tlsCfg(t, base, base.inter.Cert), postgresFake("S"))
	seed("PostgreSQL", probeAt("127.0.0.1", s10.port(), "www.example.test", StartTLSPostgres))
	s11 := startServer(t, tlsCfg(t, base, base.inter.Cert), mysqlFake(mysqlGreeting(0xffff), true))
	seed("MySQL", probeAt("127.0.0.1", s11.port(), "www.example.test", StartTLSMySQL))
	s12 := startServerWrap(t, tlsCfg(t, base, base.inter.Cert), mssqlFake(0x00), wrapTDS)
	seed("MSSQL", probeAt("127.0.0.1", s12.port(), "www.example.test", StartTLSMSSQL))

	found := 0
	for _, e := range estate {
		res, err := e.run()
		if err != nil || res == nil || len(res.Chain) == 0 {
			t.Errorf("%s: not found (err %v)", e.name, err)
			continue
		}
		found++
	}
	seeded := len(estate)
	ratio := float64(found) / float64(seeded)
	t.Logf("recall: found %d of %d seeded (%.3f)", found, seeded, ratio)
	if ratio < 1.0 {
		t.Fatalf("recall %.3f below 1.0: found %d of %d seeded", ratio, found, seeded)
	}
}

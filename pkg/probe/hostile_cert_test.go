package probe

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/testpki"
	"github.com/uvamai/meiscope-collector/internal/wirecheck"
)

// tlsRecord wraps payload as one TLS record of the given content type. The
// record version is TLS 1.2 (0x0303), what the ServerHello negotiates.
func tlsRecord(typ byte, payload []byte) []byte {
	b := []byte{typ, 0x03, 0x03, byte(len(payload) >> 8), byte(len(payload))} //nolint:gosec // G115: test records are short
	return append(b, payload...)
}

// handshakeMsg wraps a handshake body of the given type.
func handshakeMsg(typ byte, body []byte) []byte {
	b := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))} //nolint:gosec // G115: test bodies are short
	return append(b, body...)
}

// serverHello is a TLS 1.2 ServerHello selecting an RSA key exchange cipher,
// so no ServerKeyExchange follows and the client stops at the certificate.
func serverHello() []byte {
	b := []byte{0x03, 0x03}            // TLS 1.2
	b = append(b, make([]byte, 32)...) // random
	b = append(b, 0x00)                // empty session id
	b = append(b, 0x00, 0x2f)          // TLS_RSA_WITH_AES_128_CBC_SHA
	b = append(b, 0x00)                // no compression
	return b
}

// certList builds a certificate_list body: the 3-byte total length, then for
// each DER the 3-byte length and the bytes.
func certList(ders ...[]byte) []byte {
	var list []byte
	for _, d := range ders {
		list = append(list, byte(len(d)>>16), byte(len(d)>>8), byte(len(d))) //nolint:gosec // G115: test certificates are short
		list = append(list, d...)
	}
	out := []byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))} //nolint:gosec // G115: test lists are short
	return append(out, list...)
}

// rawTLSHost records everything the client sends on one connection.
type rawTLSHost struct {
	ln   net.Listener
	wg   sync.WaitGroup
	conn atomic.Int32
	mu   sync.Mutex
	got  []byte
}

func (h *rawTLSHost) port() int { return h.ln.Addr().(*net.TCPAddr).Port }

func (h *rawTLSHost) bytes() []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]byte(nil), h.got...)
}

// startRawTLSHost runs a raw TLS server that answers a ClientHello with the
// given handshake-message bytes (a crafted Certificate flight), then records
// whatever the client sends afterwards.
func startRawTLSHost(t *testing.T, certHandshake []byte) *rawTLSHost {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &rawTLSHost{ln: ln}
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.conn.Add(1)
			h.wg.Add(1)
			go func() {
				defer h.wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				// Read the ClientHello record, then answer with the crafted flight.
				hello := readOneRecord(br)
				flight := tlsRecord(recHandshake, handshakeMsg(2, serverHello()))
				flight = append(flight, tlsRecord(recHandshake, certHandshake)...)
				flight = append(flight, tlsRecord(recHandshake, handshakeMsg(14, nil))...)
				if _, err := c.Write(flight); err != nil {
					return
				}
				h.mu.Lock()
				h.got = append(h.got, hello...)
				h.mu.Unlock()
				// Record whatever the client sends after the certificate.
				for {
					rest := readOneRecord(br)
					if rest == nil {
						return
					}
					h.mu.Lock()
					h.got = append(h.got, rest...)
					h.mu.Unlock()
				}
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		h.wg.Wait()
	})
	return h
}

// recHandshake is the TLS handshake record content type.
const recHandshake = 22

// readOneRecord reads one TLS record (header and payload) or nil at EOF.
func readOneRecord(br *bufio.Reader) []byte {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil
	}
	return append(hdr, body...)
}

// TestHostileCertificates: a hostile server that sends an oversized, truncated
// or wrong-length Certificate message. The probe must stop with a handshake
// error and, on the wire, send nothing past its ClientHello and an alert (no
// key exchange, no Finished).
func TestHostileCertificates(t *testing.T) {
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	valid := handshakeMsg(11, certList(p.leaf.Raw, p.inter.Cert.Raw))

	oversized := handshakeMsg(11, certList(p.leaf.Raw))
	oversized[1], oversized[2], oversized[3] = 0, 1, 0 // claim 65536 bytes of body

	truncated := handshakeMsg(11, []byte{0x00, 0x00, 0x05, 0x00, 0x01, 0x00}) // cert length 256, no bytes

	wrong := handshakeMsg(11, certList(p.leaf.Raw))
	wrong[6] = 0x7f // certificate_list length no longer matches its bytes

	tests := []struct {
		name    string
		msg     []byte
		hostile bool
	}{
		{"valid stops at certificate", valid, false},
		{"oversized", oversized, true},
		{"truncated", truncated, true},
		{"wrong length", wrong, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := startRawTLSHost(t, tc.msg)
			res, err := newProber(p.roots, now).Probe(context.Background(), Target{Host: "127.0.0.1", Port: h.port()})
			if tc.hostile {
				var pe *PhaseError
				if !errors.As(err, &pe) || pe.Phase != PhaseHandshake {
					t.Fatalf("err = %v, want a handshake PhaseError", err)
				}
				if errors.Is(err, errStopAfterCertificate) {
					t.Fatalf("err = %v: the hostile certificate read as valid", err)
				}
			} else if err != nil || len(res.Chain) != 2 {
				t.Fatalf("res %+v, err %v: the valid certificate must be captured", res, err)
			}
			_ = h.ln.Close()
			h.wg.Wait()
			if _, werr := wirecheck.CheckClient(h.bytes()); werr != nil {
				t.Fatalf("the probe sent more than its ClientHello and an alert: %v", werr)
			}
		})
	}
}

// TestHostileCertificateChainLength: a very long chain and an unrelated
// certificate after the leaf are still read and reported, and the probe stops
// at the certificate.
func TestHostileCertificateChainLength(t *testing.T) {
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	// A chain of the same intermediate repeated, plus a stray certificate from
	// another issuer after the leaf: hostile but parseable.
	other := testpki.NewRoot(t, "Other Root", now)
	var chain []*x509.Certificate
	for range 8 {
		chain = append(chain, p.inter.Cert)
	}
	chain = append(chain, other.Cert)
	srv := startServer(t, tlsCfg(t, p, chain...), nil)
	res, err := newProber(p.roots, now).Probe(context.Background(), Target{Host: "127.0.0.1", Port: srv.port(), SNI: "www.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Chain) != 1+8+1 {
		t.Fatalf("captured %d certificates, want %d", len(res.Chain), 1+8+1)
	}
	if res.Verification.ChainInOrder {
		t.Fatal("a chain with a stray certificate after the leaf must not read as in order")
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.clientCerts.Load() != 0 || srv.hsErr == nil {
		t.Fatalf("client certs %d, server handshake err %v", srv.clientCerts.Load(), srv.hsErr)
	}
}

package probe

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// mssqlRaw answers the PRELOGIN request with a tabular result whose body is
// the caller's option list.
func mssqlRaw(body []byte) func(*server, net.Conn, *bufio.Reader) bool {
	return func(_ *server, c net.Conn, br *bufio.Reader) bool {
		if _, _, err := readTDSPacket(br); err != nil {
			return false
		}
		_, _ = c.Write(tdsPacket(tdsTabularResult, 1, body))
		return false
	}
}

func TestMSSQLHostileOptionList(t *testing.T) {
	tests := []struct {
		name string
		body []byte
	}{
		{"offset out of range", []byte{tdsOptEncryption, 0x00, 0x99, 0x00, 0x01, tdsOptTerminator}},
		{"wrong option length", []byte{tdsOptEncryption, 0x00, 0x0b, 0x00, 0x02, tdsOptTerminator}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := startServer(t, nil, mssqlRaw(tc.body))
			_, err := New(Options{}).Probe(context.Background(), Target{Host: "127.0.0.1", Port: srv.port(), StartTLS: StartTLSMSSQL, Timeout: 2 * time.Second})
			if err == nil {
				t.Fatal("probe succeeded on a hostile option list")
			}
			if strings.Contains(err.Error(), string(tc.body)) || strings.Contains(err.Error(), "select") {
				t.Fatalf("server bytes leaked into the error: %v", err)
			}
		})
	}
}

func mysqlGreetingRaw(p []byte) func(*server, net.Conn, *bufio.Reader) bool {
	return func(_ *server, c net.Conn, _ *bufio.Reader) bool {
		_, _ = c.Write(p)
		return false
	}
}

func TestMySQLGreetingHostile(t *testing.T) {
	// A greeting whose server version runs past the packet without a NUL: the
	// reader must stop and report a truncated greeting, never reading on.
	noNUL := append([]byte{10}, []byte("8.4.0-fake")...)            // no terminating NUL
	greeting := append([]byte{byte(len(noNUL)), 0, 0, 0}, noNUL...) //nolint:gosec // G115: the test greeting is short
	srv := startServer(t, nil, mysqlGreetingRaw(greeting))
	_, err := New(Options{}).Probe(context.Background(), Target{Host: "127.0.0.1", Port: srv.port(), StartTLS: StartTLSMySQL, Timeout: 2 * time.Second})
	if err == nil {
		t.Fatal("probe succeeded on a truncated greeting")
	}
	if !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("err = %v, want a truncated greeting", err)
	}
}

// TestRDPStandardSecurityReadsTheAnswer: a server that answers the negotiation
// and selects standard RDP security has its answer read and reported as "no
// TLS", which is not the same as sending no negotiation response at all.
func TestRDPStandardSecurityReadsTheAnswer(t *testing.T) {
	srv := startServer(t, nil, rdpFake(rdpNeg(rdpNegRsp, 0)))
	_, err := New(Options{}).Probe(context.Background(), Target{Host: "127.0.0.1", Port: srv.port(), StartTLS: StartTLSRDP, Timeout: 2 * time.Second})
	if err == nil || !errors.Is(err, ErrSTARTTLSNotOffered) {
		t.Fatalf("err = %v, want %v", err, ErrSTARTTLSNotOffered)
	}
	if !strings.Contains(err.Error(), "selected standard RDP security") {
		t.Fatalf("err = %v, want the standard-security answer to have been read", err)
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if got := srv.lines(); !slices.Equal(got, []string{fmt.Sprintf("%x", rdpNegotiationRequest())}) {
		t.Fatalf("server received %q, want the negotiation request to have been read", got)
	}
}

//go:build embeddedzoo

// Package embeddedzoo probes the embedded TLS zoo and OT simulators
// (test/embedded-zoo/compose.yml). The fixture runs on a container network
// with no route out and is opt-in: the test is skipped unless
// MEISCOPE_EMBEDDED_ZOO=1 and the containers are up. Run it with
// `task test:embeddedzoo` (needs a container runtime; not run in CI).
package embeddedzoo

import (
	"context"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// endpoint is one server in the zoo and whether the probe must read a
// certificate from it.
type endpoint struct {
	port int
	cert bool
}

var endpoints = []endpoint{
	{14431, true},  // mbedTLS
	{14432, true},  // wolfSSL
	{14433, true},  // lwIP-style small connection table
	{14102, false}, // Conpot (S7comm)
	{14502, false}, // Conpot (Modbus)
	{14202, false}, // Snap7
	{14503, false}, // OpenPLC
}

func waitReady(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for _, e := range endpoints {
		if !e.cert {
			continue
		}
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port))
		for {
			c, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err == nil {
				_ = c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("embedded zoo port %d not ready: %v", e.port, err)
			}
			time.Sleep(2 * time.Second)
		}
	}
}

func TestEmbeddedZoo(t *testing.T) {
	if os.Getenv("MEISCOPE_EMBEDDED_ZOO") != "1" {
		t.Skip("set MEISCOPE_EMBEDDED_ZOO=1 and start the fixture (task test:embeddedzoo)")
	}
	waitReady(t)
	for _, e := range endpoints {
		t.Run(strconv.Itoa(e.port), func(t *testing.T) {
			res, err := probe.New(probe.Options{}).Probe(context.Background(), probe.Target{
				Host: "127.0.0.1", Port: e.port, Timeout: 5 * time.Second,
			})
			if e.cert {
				if err != nil || res == nil || len(res.Chain) == 0 {
					t.Fatalf("no certificate read: %v", err)
				}
				t.Logf("certificate read, %d in the chain", len(res.Chain))
				return
			}
			// A simulator may not speak TLS; the probe must stop without
			// reading or sending more than its handshake.
			if err != nil {
				t.Logf("probe stopped: %v", err)
				return
			}
			t.Logf("outcome: chain %d", len(res.Chain))
		})
	}
}

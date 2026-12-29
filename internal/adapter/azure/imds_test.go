package azure

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/egress"
)

// proxyCreds answers "u:p" for every reference.
type proxyCreds struct{}

func (proxyCreds) Get(context.Context, string) (credential.Secret, error) {
	return credential.NewSecret("u:p"), nil
}

// TestManagedIdentityBypassesProxy: the managed-identity client of the Azure
// adapter reaches the link-local metadata service directly, also when the
// collector's client is wrapped in egress.Redacted, so the proxy never sees
// the request.
func TestManagedIdentityBypassesProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 9)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			got <- line
			_, _ = c.Write([]byte("HTTP/1.1 502 x\r\nContent-Length: 0\r\n\r\n"))
			_ = c.Close()
		}
	}()

	tr, err := egress.Transport(egress.Config{ProxyURL: "http://" + ln.Addr().String(), CredentialRef: "proxy"}, proxyCreds{}, egress.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for name, rt := range map[string]http.RoundTripper{
		"the transport":       tr,
		"wrapped in Redacted": egress.Redacted(tr, tr),
	} {
		t.Run(name, func(t *testing.T) {
			c, err := directClient(egress.Client(rt, time.Second))
			if err != nil {
				t.Fatal(err)
			}
			if resp, err := c.Get("http://169.254.169.254/metadata/identity/oauth2/token"); err == nil {
				_ = resp.Body.Close()
			}
			select {
			case seen := <-got:
				t.Fatalf("the proxy saw the metadata request: %q", seen)
			default:
			}
		})
	}
}

type unknownTransport struct{}

func (unknownTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, nil }

// TestManagedIdentityRefusesUnknownTransport: directClient refuses a transport
// it does not know rather than using it, which might send the request through a
// proxy.
func TestManagedIdentityRefusesUnknownTransport(t *testing.T) {
	if _, err := directClient(&http.Client{Transport: unknownTransport{}}); err != errDirectTransport {
		t.Fatalf("an unknown transport: %v", err)
	}
}

package egress

import (
	"strings"
	"testing"
)

// TestProxyConnectErrorText: the error names the proxy by host and the status
// number; the metadata-only text names the proxy and the status number, never
// the host.
func TestProxyConnectErrorText(t *testing.T) {
	e := &proxyConnectError{host: "proxy.example.test:3128", status: 407}
	if e.Error() != "proxy proxy.example.test:3128: the CONNECT answer was HTTP 407" {
		t.Fatalf("Error() = %q", e.Error())
	}
	if e.HTTPStatus() != 407 {
		t.Fatalf("HTTPStatus() = %d", e.HTTPStatus())
	}
	if got := e.NoName(); got != "the proxy answered HTTP 407" {
		t.Fatalf("NoName() = %q", got)
	}
	if strings.Contains(e.NoName(), "proxy.example.test") {
		t.Fatalf("NoName() shows the host: %q", e.NoName())
	}
}

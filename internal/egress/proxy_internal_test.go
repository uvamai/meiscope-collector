package egress

import (
	"strings"
	"testing"
)

// TestRedactorKeepsEachValueOnce: the same credential is added on every
// CONNECT, but the redactor keeps it once, so the list does not grow for as
// long as the service runs.
func TestRedactorKeepsEachValueOnce(t *testing.T) {
	r := new(redactor)
	r.add("user:pass")
	r.add("user:pass")
	r.add("user:pass")
	if len(r.values) != 2 { // the raw value and its base64 form
		t.Fatalf("the same value was kept %d times", len(r.values)/2)
	}
	r.add("other:pass")
	if len(r.values) != 4 {
		t.Fatalf("a new value was not added: %d entries", len(r.values))
	}
	r.add("")
	if len(r.values) != 4 {
		t.Fatalf("an empty value was added: %d entries", len(r.values))
	}
}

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

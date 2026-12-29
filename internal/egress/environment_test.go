package egress_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/egress"
)

// The proxy of the machine is not asked, a client of the collector goes on
// without it, and one that somebody forgot calls nothing. Go reads HTTPS_PROXY
// once in a process, so another one asks.
func TestIgnoreEnvironment(t *testing.T) {
	const target = "http://core.invalid/"
	if role := os.Getenv("EGRESS_CHILD"); role != "" {
		var direct atomic.Int32
		local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { direct.Add(1) }))
		defer local.Close()
		if role == "ignore" {
			egress.IgnoreEnvironment()
		}
		tr, err := egress.Transport(egress.Config{}, nil, egress.Options{})
		if err != nil {
			t.Fatal(err)
		}
		call := func(rt http.RoundTripper, url string) error {
			resp, err := egress.Client(rt, 10*time.Second).Get(url) //nolint:noctx // a test
			if err == nil {
				_ = resp.Body.Close()
			}
			return err
		}
		_ = call(tr, target)
		if role == "ignore" {
			if err := call(tr, local.URL); err != nil || direct.Load() != 1 {
				t.Errorf("a client of the collector: %v", err)
			}
			if err := call(http.DefaultTransport, local.URL); err == nil || direct.Load() != 1 {
				t.Errorf("a forgotten client: %v, %d calls", err, direct.Load())
			}
			_ = call(http.DefaultTransport, target)
		}
		return
	}
	for role, want := range map[string]int32{"use": 1, "ignore": 0} {
		var asked atomic.Int32
		proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Add(1) }))
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestIgnoreEnvironment$", "-test.count=1") //nolint:gosec // the test program itself
		cmd.Env = append(os.Environ(), "EGRESS_CHILD="+role, "HTTP_PROXY="+proxy.URL, "NO_PROXY=", "http_proxy="+proxy.URL, "no_proxy=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", role, err, out)
		}
		if asked.Load() != want {
			t.Errorf("%s: the proxy of the machine was asked %d times, want %d", role, asked.Load(), want)
		}
		proxy.Close()
	}
}

func TestIgnoreEnvironmentKeepsTheProxyOfTheCollector(t *testing.T) {
	defer egress.IgnoreEnvironment()()
	tr, err := egress.Transport(egress.Config{ProxyURL: "http://own.example:3128"}, nil, egress.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest(http.MethodGet, "https://core.example", http.NoBody) //nolint:noctx // not sent
	if u, err := tr.Proxy(r); err != nil || u == nil || u.Host != "own.example:3128" {
		t.Errorf("%v, %v", u, err)
	}
}

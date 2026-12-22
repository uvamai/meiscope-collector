package platform

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := LoadConfig(env(nil))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	want := Config{HealthAddr: DefaultHealthAddr, LogLevel: DefaultLogLevel, LogFormat: DefaultLogFormat}
	if cfg != want {
		t.Fatalf("got %+v, want %+v", cfg, want)
	}
}

func TestLoadConfigInvalid(t *testing.T) {
	cases := map[string]map[string]string{
		"http core url":  {"MEISCOPE_CORE_URL": "http://core.example"},
		"relative url":   {"MEISCOPE_CORE_URL": "/collector/v1"},
		"bad addr":       {"MEISCOPE_HEALTH_ADDR": "8090"},
		"bad level":      {"MEISCOPE_LOG_LEVEL": "loud"},
		"bad log format": {"MEISCOPE_LOG_FORMAT": "xml"},
		"bad remote":     {"MEISCOPE_STATUS_REMOTE": "sometimes"},
	}
	for name, m := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadConfig(env(m)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLoadConfigValid(t *testing.T) {
	cfg, err := LoadConfig(env(map[string]string{
		"MEISCOPE_CORE_URL":      "https://10.80.0.1",
		"MEISCOPE_HEALTH_ADDR":   ":9000",
		"MEISCOPE_LOG_LEVEL":     "debug",
		"MEISCOPE_LOG_FORMAT":    "text",
		"MEISCOPE_STATUS_REMOTE": "true",
	}))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.CoreURL != "https://10.80.0.1" || cfg.HealthAddr != ":9000" || !cfg.StatusRemote {
		t.Fatalf("unexpected config %+v", cfg)
	}
}

func TestNewLogger(t *testing.T) {
	var buf bytes.Buffer
	log, err := NewLogger(&buf, Config{LogLevel: "info", LogFormat: "json"})
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	log.Debug("hidden")
	log.Info("shown", "k", "v")
	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("want exactly one JSON record, got %q: %v", buf.String(), err)
	}
	if rec["msg"] != "shown" || rec["component"] != "collector" {
		t.Fatalf("unexpected record %v", rec)
	}
}

func TestHealthHandler(t *testing.T) {
	rr := httptest.NewRecorder()
	HealthHandler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status %d", rr.Code)
	}
	var h Health
	if err := json.Unmarshal(rr.Body.Bytes(), &h); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if h != (Health{Status: "ok", Version: Version, Commit: Commit}) {
		t.Fatalf("unexpected body %+v", h)
	}

	rr = httptest.NewRecorder()
	HealthHandler().ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status %d, want 405", rr.Code)
	}
}

func TestRedactURL(t *testing.T) {
	for _, c := range [][2]string{ //nolint:gosec // synthetic credentials: the test proves they are not printed
		{"https://core.example.test", "https://core.example.test"},
		{"https://core.example.test:8443/api/", "https://core.example.test:8443/api/"},
		{"https://user:pass@core.example.test/api", "https://REDACTED@core.example.test/api"},
		{"https://token-as-user@core.example.test", "https://REDACTED@core.example.test"},
		{" https://u:p@core.example.test ", "https://REDACTED@core.example.test"},
		{"https://u:p@core.example.test:bad-port/api", "(a URL that cannot be parsed)"},
		// The query string and the fragment are dropped.
		{"https://core.example.test/api?token=s3cret", "https://core.example.test/api"},
		{"https://core.example.test/api?", "https://core.example.test/api"},
		{"https://u:p@core.example.test/api?token=s3cret#frag-s3cret", "https://REDACTED@core.example.test/api"},
		// Without a scheme or "//" the parser sees no user information.
		{"user:s3cret@core.example.test", "(a URL that is not shown: it may carry credentials)"},
		{"https:user:s3cret@core.example.test", "(a URL that is not shown: it may carry credentials)"},
		{"/collector/v1", "/collector/v1"},
	} {
		if got := RedactURL(c[0]); got != c[1] {
			t.Errorf("RedactURL(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}

// TestLoadConfigNeverPrintsCoreURLCredentials: a core URL must not carry
// credentials, and no validation error shows them (P38-1).
func TestLoadConfigNeverPrintsCoreURLCredentials(t *testing.T) {
	for raw, want := range map[string]string{ //nolint:gosec // synthetic credentials: the test proves they are not printed
		"https://operator:s3cret-value@core.example":     "MEISCOPE_CORE_URL: must not carry a user name or password: the collector authenticates to the core with its certificate; remove them from the URL",
		"https://operator@core.example":                  "MEISCOPE_CORE_URL: must not carry a user name or password: the collector authenticates to the core with its certificate; remove them from the URL",
		"http://operator:s3cret-value@core.example":      `MEISCOPE_CORE_URL: must be an absolute https URL, got "http://REDACTED@core.example"`,
		"http://core.example/?key=s3cret-value":          `MEISCOPE_CORE_URL: must be an absolute https URL, got "http://core.example/"`,
		"operator:s3cret-value@core.example":             `MEISCOPE_CORE_URL: must be an absolute https URL, got "(a URL that is not shown: it may carry credentials)"`,
		"https://operator:s3cret-value@core.example:bad": "MEISCOPE_CORE_URL: cannot be parsed as a URL",
		"https://operator:s3cret-%zzvalue@core.example":  "MEISCOPE_CORE_URL: cannot be parsed as a URL",
	} {
		_, err := LoadConfig(env(map[string]string{"MEISCOPE_CORE_URL": raw}))
		if err == nil || err.Error() != want {
			t.Errorf("%q: error %v, want %q", raw, err, want)
			continue
		}
		if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "operator") {
			t.Errorf("%q: the error shows the credentials: %v", raw, err)
		}
	}
}

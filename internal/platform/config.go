package platform

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Default values used when the matching MEISCOPE_* variable is unset.
const (
	DefaultHealthAddr = "127.0.0.1:8090"
	DefaultLogLevel   = "info"
	DefaultLogFormat  = "json"
)

// Config is the collector's runtime configuration, read from the environment.
type Config struct {
	// CoreURL is the base URL of the Meiscope core (MEISCOPE_CORE_URL).
	// Optional: without it the collector does not contact the core.
	CoreURL string
	// HealthAddr is the local listen address of /healthz (MEISCOPE_HEALTH_ADDR).
	HealthAddr string
	// LogLevel is debug, info, warn or error (MEISCOPE_LOG_LEVEL).
	LogLevel string
	// LogFormat is json or text (MEISCOPE_LOG_FORMAT).
	LogFormat string
	// StatusRemote lets GET /status answer non-loopback callers
	// (MEISCOPE_STATUS_REMOTE=true). Off by default: only /healthz is open
	// to the network; /pause and /resume are always loopback-only.
	StatusRemote bool
}

// LoadConfig reads the configuration through getenv (os.Getenv in production)
// and validates it.
func LoadConfig(getenv func(string) string) (Config, error) {
	cfg := Config{
		CoreURL:    getenv("MEISCOPE_CORE_URL"),
		HealthAddr: valueOr(getenv("MEISCOPE_HEALTH_ADDR"), DefaultHealthAddr),
		LogLevel:   valueOr(getenv("MEISCOPE_LOG_LEVEL"), DefaultLogLevel),
		LogFormat:  valueOr(getenv("MEISCOPE_LOG_FORMAT"), DefaultLogFormat),
	}
	if v := strings.TrimSpace(getenv("MEISCOPE_STATUS_REMOTE")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return Config{}, fmt.Errorf("MEISCOPE_STATUS_REMOTE: want true or false, got %q", v)
		}
		cfg.StatusRemote = b
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	if c.CoreURL != "" {
		// The value is never printed raw: it may carry credentials, and a
		// parse error quotes the part it could not read.
		u, err := url.Parse(c.CoreURL)
		if err != nil {
			return errors.New("MEISCOPE_CORE_URL: cannot be parsed as a URL")
		}
		if u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("MEISCOPE_CORE_URL: must be an absolute https URL, got %q", RedactURL(c.CoreURL))
		}
		if u.User != nil {
			return errors.New("MEISCOPE_CORE_URL: must not carry a user name or password: the collector authenticates to the core with its certificate; remove them from the URL")
		}
		if strings.ContainsAny(c.CoreURL, "?#") {
			return errors.New("MEISCOPE_CORE_URL: must not carry a query string or a fragment (anything from \"?\" or \"#\" on): the collector authenticates to the core with its certificate; remove it from the URL")
		}
	}
	_, port, err := net.SplitHostPort(c.HealthAddr)
	if err == nil {
		_, err = net.LookupPort("tcp", port) //nolint:noctx // a number, or a name in a file of the system
	}
	if err != nil {
		return fmt.Errorf("MEISCOPE_HEALTH_ADDR: %w", err)
	}
	if _, err := parseLevel(c.LogLevel); err != nil {
		return fmt.Errorf("MEISCOPE_LOG_LEVEL: %w", err)
	}
	if c.LogFormat != "json" && c.LogFormat != "text" {
		return fmt.Errorf("MEISCOPE_LOG_FORMAT: must be json or text, got %q", c.LogFormat)
	}
	return nil
}

// RedactURL is raw for an error message, a log line or the status output:
// any user name and password are replaced, and the query string and fragment
// are dropped. A core URL should carry none of them, and none is ever shown.
func RedactURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "(a URL that cannot be parsed)"
	}
	if u.Host == "" && strings.Contains(raw, "@") {
		// No scheme or no "//": the parser sees no user information to replace.
		return "(a URL that is not shown: it may carry credentials)"
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	return u.String()
}

// RedactError is err for a log line or the status output. A request that
// fails in transport is reported by net/http as a *url.Error, whose text
// holds the whole request URL: user name, query string and fragment. That
// URL is replaced by its RedactURL form; errors.Is and errors.As still see
// err. Any other error is returned as it is.
func RedactError(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	shown := RedactURL(ue.URL)
	if shown == ue.URL {
		return err
	}
	// url.Error prints its URL with %q: one that holds a quote, a backslash
	// or a control character appears escaped, so the quoted form is replaced
	// first and the bare form after it.
	text := strings.ReplaceAll(err.Error(), strconv.Quote(ue.URL), strconv.Quote(shown))
	return &redactedError{text: strings.ReplaceAll(text, ue.URL, shown), err: err}
}

type redactedError struct {
	text string
	err  error
}

func (e *redactedError) Error() string { return e.text }
func (e *redactedError) Unwrap() error { return e.err }

func valueOr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

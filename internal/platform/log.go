package platform

import (
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"strings"
)

// NewLogger returns a structured logger writing to w in the configured format.
// Records go through wrap first, if there is one.
func NewLogger(w io.Writer, cfg Config, wrap func(slog.Handler) slog.Handler) (*slog.Logger, error) {
	level, err := parseLevel(cfg.LogLevel)
	if err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	switch cfg.LogFormat {
	case "json":
		h = slog.NewJSONHandler(w, opts)
	case "text":
		h = slog.NewTextHandler(w, opts)
	default:
		return nil, fmt.Errorf("unknown log format %q", cfg.LogFormat)
	}
	if wrap != nil {
		h = wrap(h)
	}
	return slog.New(h).With("component", "collector", "version", Version), nil
}

// ServerErrors is the ErrorLog of an http.Server. Go writes text there that names
// the other side of a connection; here it is an error like any other.
func ServerErrors(l *slog.Logger) *log.Logger {
	return log.New(serverErrors{l}, "", 0)
}

type serverErrors struct{ log *slog.Logger }

func (s serverErrors) Write(b []byte) (int, error) {
	s.log.Warn("a local HTTP server reported an error", "error", errors.New(strings.TrimSpace(string(b))))
	return len(b), nil
}

func parseLevel(s string) (slog.Level, error) {
	var l slog.Level
	if err := l.UnmarshalText([]byte(s)); err != nil {
		return 0, fmt.Errorf("unknown log level %q", s)
	}
	return l, nil
}

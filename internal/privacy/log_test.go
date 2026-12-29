package privacy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

type hiddenName struct{}

func (hiddenName) LogValue() slog.Value { return slog.StringValue("zz-marker") }

// TestLogHandler: what passes in metadata-only mode and before there is a mode.
func TestLogHandler(t *testing.T) {
	hashing := masked(t)
	hash := hashing.logHost
	const id = "0b7f3c52-0000-4000-8000-00000000000a"
	errName := errors.New("dial zz-marker.example")
	for name, c := range map[string]struct {
		attrs []any
		want  map[string]any // in metadata-only mode
		none  map[string]any // without a mode, if that is another
	}{
		"numbers and times": {
			[]any{"port", 443, "ok", true, "wait", time.Second, "at", time.Unix(0, 0).UTC(), "share", 0.5},
			map[string]any{"port": 443.0, "ok": true, "wait": 1e9, "at": "1970-01-01T00:00:00Z", "share": 0.5},
			nil,
		},
		"hosts": {
			[]any{"host", "A.zz-marker.example", "ip", "192.0.2.7", "domain", "zz-marker.example", "log", "https://ct.zz-marker.example/2026/"},
			map[string]any{"host": hash("a.zz-marker.example"), "ip": hash("192.0.2.7"), "domain": hash("zz-marker.example"), "log": hash("ct.zz-marker.example")},
			map[string]any{"host": Hidden, "ip": Hidden, "domain": Hidden, "log": Hidden},
		},
		"no host":            {[]any{"host", "zz marker", "log", "::zz-marker"}, map[string]any{"host": Hidden, "log": Hidden}, nil},
		"our own words":      {[]any{"source", "crtsh", "stream", "main", "reason", "bad_path", "use_in", "30s"}, map[string]any{"source": "crtsh", "stream": "main", "reason": "bad_path", "use_in": "30s"}, nil},
		"words of the core":  {[]any{"code", "invalid_target", "reason", "unknown:zz-marker", "message", "zz-marker"}, map[string]any{"code": "invalid_target", "reason": "unknown", "message": Hidden}, nil},
		"counted reasons":    {[]any{"rejected_reasons", map[string]int{"zz-marker": 1, "zz-marker-2": 2, "invalid_target": 3}}, map[string]any{"rejected_reasons": map[string]any{"unknown": 3.0, "invalid_target": 3.0}}, nil},
		"ids":                {[]any{"scope", id, "key_id", "k1", "collector_id", "db01.zz-marker.example"}, map[string]any{"scope": id, "key_id": "k1", "collector_id": Hidden}, nil},
		"no error":           {[]any{"error", nil}, map[string]any{"error": nil}, nil},
		"outcomes":           {[]any{"outcomes", map[string]int{"reached": 1, "zz-marker": 2}}, map[string]any{"outcomes": map[string]any{"reached": 1.0, "unknown": 2.0}}, nil},
		"another key":        {[]any{"instance", "zz-marker", "new", "zz-marker"}, map[string]any{"instance": Hidden, "new": Hidden}, nil},
		"errors":             {[]any{"error", errName, "new", errName}, map[string]any{"error": "an error", "new": "an error"}, nil},
		"an error as a text": {[]any{"error", errName.Error()}, map[string]any{"error": Hidden}, nil},
		"other values":       {[]any{"a", []string{"zz-marker"}, "b", map[string]string{"zz-marker": "x"}, "c", hiddenName{}, "e", map[string]int{"zz-marker": 1}}, map[string]any{"a": Hidden, "b": Hidden, "c": Hidden, "e": Hidden}, nil},
		"a group":            {[]any{slog.Group("g", "host", "zz-marker.example", "n", 1, "x", "zz-marker")}, map[string]any{"g": map[string]any{"host": hash("zz-marker.example"), "n": 1.0, "x": Hidden}}, map[string]any{"g": map[string]any{"host": Hidden, "n": 1.0, "x": Hidden}}},
		"counts":             {[]any{"not_sent", Counts{Dropped: map[Reason]int{BadHost: 2}}}, map[string]any{"not_sent": map[string]any{"dropped.bad_host": 2.0}}, nil},
		"a missing value":    {[]any{"zz-marker"}, map[string]any{"!BADKEY": Hidden}, nil},
	} {
		if c.none == nil {
			c.none = c.want
		}
		for _, m := range []struct {
			p    Policy
			want map[string]any
		}{{hashing, c.want}, {Policy{}, c.none}} {
			var out bytes.Buffer
			slog.New(NewLogHandler(slog.NewJSONHandler(&out, nil), func() Policy { return m.p }, func(error) string { return "an error" })).Info("a message", c.attrs...)
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"time", "level", "msg"} {
				delete(got, k)
			}
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(m.want)
			if !bytes.Equal(a, b) || strings.Contains(out.String(), "zz") {
				t.Errorf("%s, %s:\n%s\nwant %s", name, m.p, a, b)
			}
		}
	}
}

// TestLogHandlerUseInInFullMode: in Full mode the value is shown as it is.
func TestLogHandlerUseInInFullMode(t *testing.T) {
	var out bytes.Buffer
	slog.New(NewLogHandler(slog.NewJSONHandler(&out, nil), Full, func(error) string { return "an error" })).Info("a message", "use_in", "30s")
	if !strings.Contains(out.String(), `"use_in":"30s"`) {
		t.Fatalf("use_in is not shown as it is: %s", out.String())
	}
}

// TestLogHandlerFollowsTheMode: a logger that exists already, with values of its
// own, changes with the mode; Full writes what a plain logger writes.
func TestLogHandlerFollowsTheMode(t *testing.T) {
	var out, plain bytes.Buffer
	p := Full()
	at := time.Unix(0, 0)
	noTime := &slog.HandlerOptions{Level: slog.LevelDebug, ReplaceAttr: func(g []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey && len(g) == 0 {
			return slog.Time(a.Key, at)
		}
		return a
	}}
	write := func(l *slog.Logger) {
		l.With("host", "zz-marker.example", "version", "1").WithGroup("g").With("path", "/zz-marker").Debug("m", "error", errors.New("zz-marker"), "ip", "192.0.2.7")
	}
	l := slog.New(NewLogHandler(slog.NewTextHandler(&out, noTime), func() Policy { return p }, func(error) string { return "an error" }))
	write(l)
	write(slog.New(slog.NewTextHandler(&plain, noTime)))
	if out.String() != plain.String() || !strings.Contains(out.String(), "zz-marker") {
		t.Errorf("full: %s\nwithout the handler: %s", out.String(), plain.String())
	}
	out.Reset()
	p = masked(t)
	write(l)
	if s := out.String(); strings.Contains(s, "zz") || !strings.Contains(s, "version=1") || !strings.Contains(s, `g.error="an error"`) || !strings.Contains(s, "g.ip=h1:") {
		t.Error(s)
	}
	quiet := slog.New(NewLogHandler(slog.NewTextHandler(&out, nil), func() Policy { return p }, nil))
	if quiet.Enabled(context.Background(), slog.LevelDebug) || !quiet.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("the level of the handler behind it does not count")
	}
}

// TestShowHost: what a command prints of a name.
func TestShowHost(t *testing.T) {
	p := masked(t)
	hash := p.logHost("a.zz-marker.example")
	for host, want := range map[string]string{"A.zz-marker.example": hash, "*.a.zz-marker.example": "*." + hash, "zz marker": Hidden, "*.": "*." + Hidden} {
		if got := p.ShowHost(host); got != want || !strings.HasPrefix(hash, "h1:") {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
		if full, none := Full().ShowHost(host), (Policy{}).ShowHost(host); full != host || strings.Contains(none, "marker") {
			t.Errorf("%q: full %q, no mode %q", host, full, none)
		}
	}
	if p.KeyID() != publicExample().ID() || Full().KeyID() != "" || (Policy{}).KeyID() != "" {
		t.Errorf("key id %q", p.KeyID())
	}
}

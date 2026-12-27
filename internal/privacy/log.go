package privacy

import (
	"context"
	"log/slog"
	"net/url"
	"regexp"
	"slices"

	"github.com/uvamai/meiscope-collector/internal/hostmask"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// Hidden stands in a log for a value that could be or hold a name.
const Hidden = "[hidden]"

// NewLogHandler returns a handler that keeps names out of next. mode is asked
// for each record: with Full the record passes as it is. In metadata-only mode,
// and as long as there is no mode, a value passes only if it is known to hold
// no name:
//   - an error becomes the text that errorText gives for it;
//   - a host is hashed as in an observation of a probe;
//   - a number, a time or a yes or no passes, and a text only under one of the
//     keys in logTexts. Everything else is Hidden.
//
// The message passes, so it has to be constant. A test of the program looks at
// every call.
func NewLogHandler(next slog.Handler, mode func() Policy, errorText func(error) string) slog.Handler {
	return &logHandler{clear: next, masked: next, mode: mode, errorText: errorText}
}

type logHandler struct {
	clear, masked slog.Handler // the same, but for what WithAttrs was given
	mode          func() Policy
	errorText     func(error) string
}

func (h *logHandler) Enabled(ctx context.Context, l slog.Level) bool { return h.clear.Enabled(ctx, l) }

func (h *logHandler) Handle(ctx context.Context, r slog.Record) error {
	p := h.mode()
	if p.mode == full {
		return h.clear.Handle(ctx, r)
	}
	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(h.mask(p, a))
		return true
	})
	return h.masked.Handle(ctx, out)
}

// WithAttrs masks now what is logged later, perhaps in a mode that is not known
// yet, so a host is hidden here.
func (h *logHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	masked := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		masked[i] = h.mask(Policy{}, a)
	}
	c := *h
	c.clear, c.masked = h.clear.WithAttrs(attrs), h.masked.WithAttrs(masked)
	return &c
}

func (h *logHandler) WithGroup(name string) slog.Handler {
	c := *h
	c.clear, c.masked = h.clear.WithGroup(name), h.masked.WithGroup(name)
	return &c
}

// logTexts are the keys whose texts the collector chooses itself, or that are
// ids and names of keys which the core has chosen.
var logTexts = []string{
	"adapter", "component", "ct_interval", "lock", "max_age", "mode", "retry_in",
	"scope_refresh", "source", "starttls", "stream", "switches", "trusts", "version",
}

// logReasons are the reasons of this program under the key "reason", beside the
// codes of rejections.
var logReasons = []string{
	"no_host", "no_rows", "no_last_fetched", "bad_sha1", "bad_sha256", "bad_path", "bad_line", "unknown_query", "other_query", "removed_event",
	"skipped_oversize", "skipped_excluded", "skipped_limit", "skipped_feature_disabled",
	"the collector certificate expired",
}

// logID is the form of an id from the core.
var logID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

func (h *logHandler) mask(p Policy, a slog.Attr) slog.Attr {
	v := a.Value
	if c, ok := v.Any().(Counts); ok {
		return slog.Any(a.Key, c) // names of reasons and fields
	}
	v = v.Resolve()
	switch v.Kind() {
	case slog.KindBool, slog.KindInt64, slog.KindUint64, slog.KindFloat64, slog.KindDuration, slog.KindTime:
		return a
	case slog.KindGroup:
		var in []slog.Attr
		for _, g := range v.Group() {
			in = append(in, h.mask(p, g))
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(in...)}
	case slog.KindString:
		return slog.String(a.Key, p.logText(a.Key, v.String()))
	default:
	}
	switch x := v.Any().(type) {
	case error:
		return slog.String(a.Key, h.errorText(x))
	case map[string]int:
		if a.Key == "rejected_reasons" {
			n := map[string]int{}
			for code, c := range x {
				n[knownCode(code)] += c
			}
			return slog.Any(a.Key, n)
		}
	}
	return slog.String(a.Key, Hidden)
}

func (p Policy) logText(key, text string) string {
	switch key {
	case "host", "ip", "domain":
		return p.logHost(text)
	case "log": // the address of a CT log
		if u, err := url.Parse(text); err == nil {
			return p.logHost(u.Hostname())
		}
	case "code", "reason":
		return knownCode(text)
	case "collector_id", "key_id", "scope":
		if logID.MatchString(text) {
			return text
		}
	default:
		if slices.Contains(logTexts, key) {
			return text
		}
	}
	return Hidden
}

func (p Policy) logHost(host string) string {
	if p.mode != metadataOnly {
		return Hidden
	}
	h, err := hostmask.Hash(p.key(), host)
	if err != nil {
		return Hidden
	}
	return h
}

// knownCode returns a reason or code for which this program has a word, else
// "unknown": the core can send any text.
func knownCode(code string) string {
	if slices.Contains(submit.RejectionCodes, code) || code == submit.LocalStoreDisabled || slices.Contains(logReasons, code) {
		return code
	}
	return "unknown"
}

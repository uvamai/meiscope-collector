package credential

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// holder keeps a secret in an unexported field, as clients that hold a token
// do. fmt cannot call the methods of such a field, so it prints what the
// Secret itself is made of.
type holder struct {
	name string
	s    Secret
	p    *Secret
	list []Secret
	m    map[string]Secret
	any  any
}

type exported struct{ S Secret }

// TestSecretNeverPrintsWhereverItIsHeld prints a secret with every verb, on
// its own and inside other values, and through the log handlers.
func TestSecretNeverPrintsWhereverItIsHeld(t *testing.T) {
	const value = "hunter2-synthetic"
	s := NewSecret(value)
	h := holder{name: "n", s: s, p: &s, list: []Secret{s}, m: map[string]Secret{"k": s}, any: s}
	// The value as text, in hex, and as the list of its bytes.
	leaks := []string{value, fmt.Sprintf("%x", value), fmt.Sprintf("%X", value), strings.Trim(fmt.Sprintf("%d", []byte(value)), "[]")}
	check := func(what, out string) {
		t.Helper()
		for _, l := range leaks {
			if strings.Contains(out, l) {
				t.Errorf("%s shows the value: %s", what, out)
				return
			}
		}
	}
	values := map[string]any{
		"secret": s, "pointer": &s, "holder": h, "holder pointer": &h, "slice": []Secret{s}, "array": [1]Secret{s},
		"map": map[string]Secret{"k": s}, "map key": map[Secret]int{s: 1}, "exported": exported{s}, "holders": []holder{h},
	}
	for name, v := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "% x", "%d", "%c", "%U", "%t", "%p", "%T", "%z"} {
			check(name+" "+verb, fmt.Sprintf(verb, v))
		}
		for kind, mk := range map[string]func(*bytes.Buffer) slog.Handler{
			"text": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
			"json": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
		} {
			var b bytes.Buffer
			slog.New(mk(&b)).Info("m", "v", v)
			check(name+" in the "+kind+" log", b.String())
		}
		if j, err := json.Marshal(v); err == nil {
			check(name+" as JSON", string(j))
		}
		check(name+" in an error", fmt.Errorf("failed: %v", v).Error())
	}
	if s.Reveal() != value || (Secret{}).Reveal() != "" || !(Secret{}).Empty() {
		t.Fatal("Reveal or Empty")
	}
	for verb, want := range map[string]string{"%v": "[redacted]", "%d": "[redacted]", "%#v": "credential.Secret{[redacted]}"} {
		if got := fmt.Sprintf(verb, s); got != want {
			t.Errorf("a secret on its own prints %s with %s, want %s", got, verb, want)
		}
	}
}

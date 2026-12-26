package adapter_test

import (
	"testing"

	"github.com/uvamai/meiscope-collector/internal/adapter"
)

// FuzzParseConfig checks the adapter configuration parser (strict JSON plus
// name/reference/secret checks) for panics and for drift between ParseConfig
// and Config.Check.
func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(`{"name":"osq","adapter":"osquery"}`))
	f.Add([]byte(`{"name":"a","adapter":"osquery","settings":{"query":"x"},"credentials":{"api_token":"api_token"}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"name":"A","adapter":"osquery"}`))
	f.Add([]byte(`{"name":"a","adapter":"osquery","settings":{"token":"secret"}}`))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		c, err := adapter.ParseConfig(b)
		if err != nil {
			return
		}
		// ParseConfig already ran Check; a config it accepted must pass Check.
		if err := c.Check(); err != nil {
			t.Fatalf("ParseConfig accepted a config Check rejects: %v", err)
		}
	})
}

// FuzzDecodeCursor checks the cursor-state decoder, used to read each
// adapter instance's stored delta watermark.
func FuzzDecodeCursor(f *testing.F) {
	f.Add([]byte(``))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"files":{"a":"b"}}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		var m map[string]string
		_ = adapter.DecodeCursor(adapter.Cursor(string(b)), &m)
	})
}

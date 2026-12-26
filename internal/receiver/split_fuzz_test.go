package receiver_test

import (
	"encoding/json"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/receiver"
)

// FuzzSplitEvents checks the event-body splitter (newline-delimited JSON, a
// JSON array, or the osquery TLS-logger envelope) for panics and for
// exceeding its own event and size bounds.
func FuzzSplitEvents(f *testing.F) {
	f.Add([]byte(`{"a":1}`))
	f.Add([]byte("{\"a\":1}\n{\"b\":2}\n"))
	f.Add([]byte(`[{"a":1},{"b":2}]`))
	f.Add([]byte(`{"log_type":"result","data":[{"a":1}]}`))
	f.Add([]byte(`{"log_type":"status","data":[{"a":1}]}`))
	f.Add([]byte(``))
	f.Add([]byte(`[`))

	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > receiver.MaxBodyBytes {
			t.Skip()
		}
		events, err := receiver.SplitEvents(body)
		if err != nil {
			return
		}
		if len(events) > receiver.MaxEventsPerRequest {
			t.Fatalf("SplitEvents returned %d events, over the cap", len(events))
		}
		for _, e := range events {
			if len(e) > receiver.MaxEventBytes {
				t.Fatalf("event larger than MaxEventBytes: %d", len(e))
			}
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(e, &obj); err != nil {
				t.Fatalf("event is not a JSON object: %v", err)
			}
		}
	})
}

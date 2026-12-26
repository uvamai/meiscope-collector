package osquery_test

import (
	"testing"

	"github.com/uvamai/meiscope-collector/internal/adapter/osquery"
)

// FuzzValidateEvent checks the pushed-log-event validator (untrusted osquery
// result events) for panics. The content is only ever parsed as data.
func FuzzValidateEvent(f *testing.F) {
	f.Add([]byte(`{"name":"meiscope_certificates_posix","hostIdentifier":"web01","snapshot":[{"common_name":"example.com"}]}`))
	f.Add([]byte(`{"name":"meiscope_certificates_posix","hostIdentifier":"web01","columns":{"path":"/x"}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`{"name":"nope","hostIdentifier":"h"}`))
	f.Add([]byte(`{"name":"meiscope_certificates_posix","hostIdentifier":"","snapshot":[]}`))

	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<20 {
			t.Skip()
		}
		_ = osquery.ValidateEvent(b)
	})
}

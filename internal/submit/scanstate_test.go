package submit_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/retry"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

func scanStateServer(t *testing.T, status int, body string) (*submit.Client, *atomic.Int64, *atomic.Value) {
	t.Helper()
	var calls atomic.Int64
	var query atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != submit.ScanStatePath || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		query.Store(r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	cl, err := submit.New(srv.URL, srv.Client(), privacy.Full(), submit.WithRetry(retry.Policy{Attempts: 3}))
	if err != nil {
		t.Fatal(err)
	}
	return cl, &calls, &query
}

// TestScanStateValid: a valid answer is read, and the known numbers are sent.
func TestScanStateValid(t *testing.T) {
	cl, _, q := scanStateServer(t, 200, `{"paused":true,"number":12,"search_continue":3}`)
	s, err := cl.ScanStateOf(context.Background(), 11, 2)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Paused || s.Number != 12 || s.SearchContinue != 3 {
		t.Fatalf("answer %+v", s)
	}
	if got := q.Load(); got != "known=11&search_known=2" {
		t.Fatalf("query %v", got)
	}
}

// TestScanState503IsNoAnswer (S7): the current core answers 503 not_in_use.
// That is no answer, it is asked once (no retry inside a poll), and the
// caller gets an error.
func TestScanState503IsNoAnswer(t *testing.T) {
	cl, calls, _ := scanStateServer(t, 503, `{"type":"about:blank","title":"Service Unavailable","status":503,"code":"not_in_use"}`)
	if _, err := cl.ScanStateOf(context.Background(), 0, 0); err == nil {
		t.Fatal("a 503 was taken as an answer")
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
}

// TestScanStateInvalidAnswers: anything but a valid ScanState is no answer.
func TestScanStateInvalidAnswers(t *testing.T) {
	for name, body := range map[string]string{
		"missing field":  `{"paused":false,"number":1}`,
		"extra field":    `{"paused":false,"number":1,"search_continue":0,"x":1}`,
		"field twice":    `{"paused":true,"paused":false,"number":1,"search_continue":0}`,
		"null paused":    `{"paused":null,"number":1,"search_continue":0}`,
		"string number":  `{"paused":false,"number":"1","search_continue":0}`,
		"negative":       `{"paused":false,"number":-1,"search_continue":0}`,
		"fraction":       `{"paused":false,"number":1.0,"search_continue":0}`,
		"exponent":       `{"paused":false,"number":1e3,"search_continue":0}`,
		"above maximum":  `{"paused":false,"number":9007199254740992,"search_continue":0}`,
		"leading zero":   `{"paused":false,"number":01,"search_continue":0}`,
		"trailing value": `{"paused":false,"number":1,"search_continue":0}{}`,
		"array":          `[]`,
		"empty":          ``,
		"not json":       `paused`,
		"null":           `null`,
	} {
		cl, _, _ := scanStateServer(t, 200, body)
		if s, err := cl.ScanStateOf(context.Background(), 0, 0); !errors.Is(err, submit.ErrScanStateInvalid) {
			t.Errorf("%s: %+v, %v; want ErrScanStateInvalid", name, s, err)
		}
	}
}

// TestScanStateLargestNumber: the largest number is valid.
func TestScanStateLargestNumber(t *testing.T) {
	cl, _, _ := scanStateServer(t, 200, `{"paused":false,"number":9007199254740991,"search_continue":9007199254740991}`)
	s, err := cl.ScanStateOf(context.Background(), 0, 0)
	if err != nil || s.Number != submit.MaxStateNumber {
		t.Fatalf("%+v, %v", s, err)
	}
	if _, err := cl.ScanStateOf(context.Background(), submit.MaxStateNumber+1, 0); err == nil {
		t.Fatal("a known number above the maximum was sent")
	}
}

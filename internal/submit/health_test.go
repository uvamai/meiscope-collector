package submit_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/retry"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// healthCore answers POST /collector/v1/health with status and records what it got.
func healthCore(t *testing.T, status int) (*submit.Client, *atomic.Int32, *[]byte, *http.Header) {
	t.Helper()
	var calls atomic.Int32
	var got []byte
	var hdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != submit.HealthPath {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		got, _ = io.ReadAll(r.Body)
		hdr = r.Header.Clone()
		if status != http.StatusNoContent {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"title":"x","status":503,"code":"not_in_use"}`))
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	// A retry policy for other calls: a report is still sent once.
	cl, err := submit.New(srv.URL, srv.Client(), privacy.Full(), submit.WithRetry(retry.Policy{Attempts: 3}))
	if err != nil {
		t.Fatal(err)
	}
	return cl, &calls, &got, &hdr
}

// TestPostHealthSendsPlainJSONOnce: the body goes as it is (no gzip), once.
func TestPostHealthSendsPlainJSONOnce(t *testing.T) {
	cl, calls, got, hdr := healthCore(t, http.StatusNoContent)
	body := []byte(`{"version":"dev"}`)
	if err := cl.PostHealth(context.Background(), body); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || !bytes.Equal(*got, body) {
		t.Errorf("%d calls, body %q", calls.Load(), *got)
	}
	if hdr.Get("Content-Encoding") != "" || hdr.Get("Content-Type") != "application/json" {
		t.Errorf("headers: %v", *hdr)
	}
}

// TestPostHealthNotTakenIsNotRetried: a core that takes no reports (503) is asked
// once; the next report holds the same totals.
func TestPostHealthNotTakenIsNotRetried(t *testing.T) {
	cl, calls, _, _ := healthCore(t, http.StatusServiceUnavailable)
	err := cl.PostHealth(context.Background(), []byte(`{}`))
	if err == nil || calls.Load() != 1 {
		t.Errorf("%d calls, %v", calls.Load(), err)
	}
}

// TestPostHealthRefusesALargeBody: a body above 16 KiB, or none, is not sent.
func TestPostHealthRefusesALargeBody(t *testing.T) {
	cl, calls, _, _ := healthCore(t, http.StatusNoContent)
	for _, body := range [][]byte{nil, []byte(strings.Repeat(" ", 16<<10+1))} {
		if err := cl.PostHealth(context.Background(), body); !errors.Is(err, submit.ErrHealthTooLarge) {
			t.Errorf("%d bytes: %v", len(body), err)
		}
	}
	if calls.Load() != 0 {
		t.Errorf("%d calls", calls.Load())
	}
	if err := cl.PostHealth(context.Background(), []byte(strings.Repeat(" ", 16<<10))); err != nil {
		t.Errorf("exactly 16 KiB: %v", err)
	}
}

// TestPostHealthTooSoonIsNotRetried (0.13.0): 429 is asked once and is an
// error; the collector reports again at its next interval, not at Retry-After.
func TestPostHealthTooSoonIsNotRetried(t *testing.T) {
	cl, calls, _, _ := healthCore(t, http.StatusTooManyRequests)
	err := cl.PostHealth(context.Background(), []byte(`{}`))
	if err == nil || calls.Load() != 1 {
		t.Errorf("%d calls, %v", calls.Load(), err)
	}
}

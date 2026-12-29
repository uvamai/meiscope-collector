package submit_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
)

// TestDataModeHeaderIsSentAndRead: the client sends its own mode and reports
// the core's answer header, whether it is present, and its value.
func TestDataModeHeaderIsSentAndRead(t *testing.T) {
	var sent []string
	var got []submit.DataModeAnswer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = append(sent, r.Header.Get(submit.HeaderDataMode))
		w.Header().Set(submit.HeaderDataMode, submit.DataModeMetadataOnly)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"domains":[]}`))
	}))
	defer srv.Close()

	cl, err := submit.New(srv.URL, srv.Client(), privacy.Full(),
		submit.WithDataMode(func() string { return submit.DataModeFull }),
		submit.WithDataModeAnswer(func(a submit.DataModeAnswer) { got = append(got, a) }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.OwnedDomains(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0] != submit.DataModeFull {
		t.Errorf("sent %q", sent)
	}
	if len(got) != 1 || got[0] != (submit.DataModeAnswer{Status: http.StatusOK, Value: submit.DataModeMetadataOnly, Present: true}) {
		t.Errorf("read %+v", got)
	}
}

// TestDataModeHeaderAbsentAndEmpty: an absent header is not the same as one
// whose value is empty; both are reported, and their difference is told.
func TestDataModeHeaderAbsentAndEmpty(t *testing.T) {
	for name, set := range map[string]bool{"absent": false, "empty": true} {
		t.Run(name, func(t *testing.T) {
			var got []submit.DataModeAnswer
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if set {
					w.Header().Set(submit.HeaderDataMode, "")
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"domains":[]}`))
			}))
			defer srv.Close()
			cl, err := submit.New(srv.URL, srv.Client(), privacy.Full(),
				submit.WithDataModeAnswer(func(a submit.DataModeAnswer) { got = append(got, a) }))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cl.OwnedDomains(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Present != set || got[0].Value != "" {
				t.Errorf("read %+v, want present=%t value=%q", got, set, "")
			}
		})
	}
}

// TestDataModeAnswerOnEveryStatus: the header is read on a refused answer too,
// not only on a successful one.
func TestDataModeAnswerOnEveryStatus(t *testing.T) {
	var got []submit.DataModeAnswer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(submit.HeaderDataMode, submit.DataModeUnknown)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"title":"refused","status":401}`))
	}))
	defer srv.Close()
	cl, err := submit.New(srv.URL, srv.Client(), privacy.Full(),
		submit.WithDataModeAnswer(func(a submit.DataModeAnswer) { got = append(got, a) }))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cl.OwnedDomains(context.Background())
	if len(got) != 1 || got[0] != (submit.DataModeAnswer{Status: http.StatusUnauthorized, Value: submit.DataModeUnknown, Present: true}) {
		t.Errorf("read %+v", got)
	}
}

// TestDataModeGateIsReaskedBeforeEveryRetry: the gate is asked again before
// every repeat of an observation request, so a batch that the first answer (a
// 503 the client would otherwise retry) made the gate refuse is not sent
// again; the refusal ends the call after one wire send.
func TestDataModeGateIsReaskedBeforeEveryRetry(t *testing.T) {
	var sends, checks int
	refused := errors.New("refused by the gate")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sends++
		w.Header().Set(submit.HeaderDataMode, submit.DataModeMetadataOnly)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	cl, err := submit.New(srv.URL, srv.Client(), gateFunc(func([]submit.Observation) error {
		checks++
		if checks > 1 {
			return refused
		}
		return nil
	}), submit.WithClock(clock.NewFake(time.Now())))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Submit(context.Background(), []submit.Observation{ctObservation(0)}); !errors.Is(err, refused) {
		t.Fatalf("want the gate's refusal, got %v", err)
	}
	if sends != 1 {
		t.Fatalf("the body was sent %d times; want 1", sends)
	}
}

// TestHealthPost: the health report carries the data-mode header and reads the
// core's answer, ignores a non-401 answer, and tells a 401 apart.
func TestHealthPost(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		header string
	}{
		"accepted": {http.StatusNoContent, submit.DataModeFull},
		"closed":   {http.StatusServiceUnavailable, submit.DataModeUnknown},
		"refused":  {http.StatusUnauthorized, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var got []submit.DataModeAnswer
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if c.header != "" {
					w.Header().Set(submit.HeaderDataMode, c.header)
				}
				w.WriteHeader(c.status)
			}))
			defer srv.Close()
			cl, err := submit.New(srv.URL, srv.Client(), privacy.Full(),
				submit.WithDataMode(func() string { return submit.DataModeMetadataOnly }),
				submit.WithDataModeAnswer(func(a submit.DataModeAnswer) { got = append(got, a) }))
			if err != nil {
				t.Fatal(err)
			}
			err = cl.Health(context.Background(), []byte(`{"version":"0.0.0","mode":"metadata_only"}`))
			if name == "refused" {
				if !submit.IsPermanent(err) {
					t.Fatalf("a 401 is not permanent: %v", err)
				}
			} else if err != nil {
				t.Fatalf("%v", err)
			}
			if len(got) != 1 || got[0].Status != c.status {
				t.Errorf("answer %+v", got)
			}
		})
	}
}

package submit_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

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

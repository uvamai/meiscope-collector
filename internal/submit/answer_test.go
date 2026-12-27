package submit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/retry"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// answering returns a client of a core that answers every request with
// status and body.
func answering(t *testing.T, status int, body string, opts ...submit.Option) *submit.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	cl, err := submit.New(srv.URL, srv.Client(), privacy.Full(), append([]submit.Option{submit.WithRetry(retry.Policy{})}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

func ctObservations(n int) []submit.Observation {
	out := make([]submit.Observation, n)
	for i := range out {
		out[i] = ctObservation(i)
	}
	return out
}

// TestAnswerMustFitTheBatch: an answer that rejects an observation twice, one
// that was not sent, or is larger than the batch allows, is an error and gives
// no rejection to the caller.
func TestAnswerMustFitTheBatch(t *testing.T) {
	rej := func(idx ...int) string {
		var s []string
		for _, i := range idx {
			s = append(s, fmt.Sprintf(`{"index":%d,"code":"invalid_target","message":"m"}`, i))
		}
		return `{"accepted":0,"duplicates":0,"rejected":[` + strings.Join(s, ",") + `]}`
	}
	for name, c := range map[string]struct{ body, want string }{
		"twice":     {rej(0, 1, 0), "more than once"},
		"negative":  {rej(-1), "observation -1 of a batch of 3"},
		"outside":   {rej(3), "observation 3 of a batch of 3"},
		"too large": {rej(0) + strings.Repeat(" ", 1<<20), "larger than"},
		"no list":   {`{"accepted":0,"duplicates":0,"rejected":{}}`, "want a JSON array"},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := answering(t, http.StatusAccepted, c.body).Submit(context.Background(), ctObservations(3))
			if err == nil || !strings.Contains(err.Error(), c.want) || len(res.Rejected) != 0 || res.Batches != 0 {
				t.Fatalf("%+v, %v", res, err)
			}
		})
	}
	// Each once, in any order, with room for the largest batch.
	all := make([]int, submit.MaxBatch)
	for i := range all {
		all[i] = submit.MaxBatch - 1 - i
	}
	res, err := answering(t, http.StatusAccepted, rej(all...)).Submit(context.Background(), ctObservations(submit.MaxBatch))
	if err != nil || len(res.Rejected) != submit.MaxBatch || res.Reasons["invalid_target"] != submit.MaxBatch {
		t.Fatalf("%d rejections, %v", len(res.Rejected), err)
	}
}

// TestIndicesReferToTheWholeSlice: with several batches, each answer is checked
// against its own batch and reported against what Submit was given.
func TestIndicesReferToTheWholeSlice(t *testing.T) {
	cl := answering(t, http.StatusAccepted, `{"accepted":1,"duplicates":0,"rejected":[{"index":1,"code":"invalid_target","message":"m"}]}`, submit.WithBatchSize(2))
	res, err := cl.Submit(context.Background(), ctObservations(4))
	if err != nil || len(res.Rejected) != 2 || res.Rejected[0].Index != 1 || res.Rejected[1].Index != 3 {
		t.Fatalf("%+v, %v", res, err)
	}
}

// TestSwitchMessageForAnotherObservation: the switch concerns local-store
// observations only; the same message for a CT observation is a final rejection.
func TestSwitchMessageForAnotherObservation(t *testing.T) {
	body, _ := json.Marshal(submit.ObservationBatchResult{Rejected: []submit.Rejection{
		{Index: 0, Code: "invalid_target", Message: submittest.LocalStoreDisabledMessage},
		{Index: 1, Code: "invalid_target", Message: submittest.LocalStoreDisabledMessage},
	}})
	res, err := answering(t, http.StatusAccepted, string(body)).Submit(context.Background(), []submit.Observation{ctObservation(0), fileObservation()})
	if err != nil || res.Withheld() != 1 || res.Reasons["invalid_target"] != 1 || res.Reasons[submit.LocalStoreDisabled] != 1 {
		t.Fatalf("%+v, %v", res, err)
	}
}

// TestUnknownCodesAreBounded: an answer with a new code for every observation
// gives 21 log lines and 21 reasons, however many follow, and long texts are
// cut.
func TestUnknownCodesAreBounded(t *testing.T) {
	var out submit.ObservationBatchResult
	for i := range 500 {
		out.Rejected = append(out.Rejected, submit.Rejection{Index: i, Code: fmt.Sprintf("c%03d", i) + strings.Repeat("x", 500), Message: strings.Repeat("é", 1000)})
	}
	body, _ := json.Marshal(out)
	var logs bytes.Buffer
	cl := answering(t, http.StatusAccepted, string(body), submit.WithLogger(slog.New(slog.NewTextHandler(&logs, nil))))
	for range 2 {
		res, err := cl.Submit(context.Background(), ctObservations(500))
		if err != nil || len(res.Rejected) != 500 || len(res.Reasons) != 21 || res.Reasons["unknown:(others)"] != 480 {
			t.Fatalf("%d rejections, %d reasons, %v", len(res.Rejected), len(res.Reasons), err)
		}
		for _, r := range res.Rejected {
			if len(r.Code) > 110 || len(r.Message) > 1030 {
				t.Fatalf("code of %d and message of %d bytes", len(r.Code), len(r.Message))
			}
		}
	}
	if n := strings.Count(logs.String(), "\n"); n != 21 {
		t.Fatalf("%d lines logged, want 21", n)
	}
}

// TestProblemTextIsCut: the text of a refusal goes into errors, logs and the
// status; the core does not decide how long it is.
func TestProblemTextIsCut(t *testing.T) {
	long := strings.Repeat("d", 50_000)
	for _, body := range []string{long, `{"title":"` + long + `","detail":"` + long + `"}`} {
		_, err := answering(t, http.StatusBadRequest, body).Submit(context.Background(), ctObservations(1))
		if !submit.IsPermanent(err) || len(err.Error()) > 3000 || !strings.Contains(err.Error(), "ddd") {
			t.Fatalf("error of %d bytes", len(err.Error()))
		}
	}
}

// TestListsAreBounded: more scopes or owned domains than any tenant has are an
// error, not that many entries in memory and log lines.
func TestListsAreBounded(t *testing.T) {
	list := func(key, entry string, n int) string {
		return `{"` + key + `":[` + strings.TrimSuffix(strings.Repeat(entry+",", n), ",") + `]}`
	}
	ctx := context.Background()
	if got, err := answering(t, http.StatusOK, list("domains", `"a.example"`, 10_000)).OwnedDomains(ctx); err != nil || len(got) != 10_000 {
		t.Fatalf("%d domains, %v", len(got), err)
	}
	if _, err := answering(t, http.StatusOK, list("domains", `"a.example"`, 10_001)).OwnedDomains(ctx); err == nil || !strings.Contains(err.Error(), "more than 10000") {
		t.Fatalf("domains: %v", err)
	}
	if _, err := answering(t, http.StatusOK, list("scopes", `{}`, 10_001)).Scopes(ctx); err == nil || !strings.Contains(err.Error(), "more than 10000") {
		t.Fatalf("scopes: %v", err)
	}
	if got, err := answering(t, http.StatusOK, `{"scopes":[]}`).Scopes(ctx); err != nil || got == nil {
		t.Fatalf("an empty list of scopes: %v, %v", got, err)
	}
}

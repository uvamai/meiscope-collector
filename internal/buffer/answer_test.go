package buffer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/retry"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// answer is a submitter that gives one fixed result.
type answer struct{ res submit.Result }

func (a answer) Submit(context.Context, []submit.Observation) (submit.Result, error) {
	return a.res, nil
}

func switchedOff(idx ...int) []submit.Rejection {
	var out []submit.Rejection
	for _, i := range idx {
		out = append(out, submit.Rejection{Index: i, Code: "invalid_target", Message: submittest.LocalStoreDisabledMessage})
	}
	return out
}

// overHTTP is the real client of a core that gives the fixed answer.
func overHTTP(t *testing.T, rejected []submit.Rejection) buffer.Submitter {
	t.Helper()
	body, err := json.Marshal(submit.ObservationBatchResult{Rejected: rejected})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	cl, err := submit.New(srv.URL, srv.Client(), privacy.Full(), submit.WithRetry(retry.Policy{}))
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

func direct(_ *testing.T, rejected []submit.Rejection) buffer.Submitter {
	return answer{submit.Result{Rejected: rejected}}
}

// TestAnswerThatDoesNotFitTheBatch: an answer that names an observation twice,
// or one that was not sent, changes nothing: no file, no count and no log line
// but the error, for the buffer and for the held observations, with the real
// client and with the buffer's own check. The memory it takes does not grow
// with the number of repeats.
func TestAnswerThatDoesNotFitTheBatch(t *testing.T) {
	repeat := func(n int) []submit.Rejection { return switchedOff(make([]int, n)...) }
	invalid := []submit.Rejection{{Index: 1, Code: "invalid_target", Message: "m"}, {Index: 1, Code: "invalid_target", Message: "m"}}
	for via, sub := range map[string]func(*testing.T, []submit.Rejection) buffer.Submitter{"http": overHTTP, "direct": direct} {
		for _, op := range []string{"flush", "release"} {
			t.Run(via+"/"+op, func(t *testing.T) {
				dir, clk := t.TempDir(), clock.NewFake(t0)
				var logs bytes.Buffer
				b := open(t, dir, key(t), clk, func(o *buffer.Options) { o.Log = slog.New(slog.NewTextHandler(&logs, nil)) })
				mustEnqueue(t, b, files(2, 0)...)
				call := b.Flush
				if op == "release" {
					call = b.Release
					if res := flush(t, b, direct(t, switchedOff(0, 1)), 0); res.Held != 2 {
						t.Fatalf("setup: %+v", res)
					}
				}
				depth, held, before := b.Depth(), b.Held(), snapshot(t, dir)
				used := map[int]uint64{}
				for name, rejected := range map[string][]submit.Rejection{
					"2 repeats": repeat(2), "60000 repeats": repeat(60_000), "a final one twice": invalid,
					"negative": switchedOff(-1), "outside": switchedOff(2), "outside, not withheld": {{Index: 2, Code: "invalid_outcome"}},
				} {
					s := sub(t, rejected)
					var m0, m1 runtime.MemStats
					runtime.ReadMemStats(&m0)
					res, err := call(context.Background(), s, 0)
					runtime.ReadMemStats(&m1)
					used[len(rejected)] = max(used[len(rejected)], m1.TotalAlloc-m0.TotalAlloc)
					if err == nil || res.Sent != 0 || res.Held != 0 || b.Depth() != depth || b.Held() != held {
						t.Fatalf("%s: %+v, %v, depth %d, held %d", name, res, err, b.Depth(), b.Held())
					}
					if !maps.EqualFunc(before, snapshot(t, dir), bytes.Equal) {
						t.Fatalf("%s: a file changed", name)
					}
				}
				if logs.Len() != 0 {
					t.Errorf("logged:\n%s", logs.String())
				}
				if used[60_000] > used[2]+1<<20 {
					t.Errorf("60000 repeats took %d bytes, 2 took %d", used[60_000], used[2])
				}
			})
		}
	}
}

// TestOnlyLocalStoreObservationsAreHeld: the core's switch concerns store and
// file observations. The same message for a probe or a CT observation is a
// final rejection like any other, so nothing waits for a switch that will never
// release it.
func TestOnlyLocalStoreObservationsAreHeld(t *testing.T) {
	for name, o := range map[string]submit.Observation{"probe": endpoint(0), "ct": ctEntry()} {
		for via, sub := range map[string]func(*testing.T, []submit.Rejection) buffer.Submitter{"http": overHTTP, "direct": direct} {
			t.Run(name+"/"+via, func(t *testing.T) {
				var logs bytes.Buffer
				b := open(t, t.TempDir(), key(t), clock.NewFake(t0), func(b *buffer.Options) { b.Log = slog.New(slog.NewTextHandler(&logs, nil)) })
				mustEnqueue(t, b, o, obs(0))
				res := flush(t, b, sub(t, switchedOff(0, 1)), 0)
				if res.Rejected != 1 || res.Held != 1 || b.Depth() != 0 || b.Held() != 1 {
					t.Fatalf("%+v, depth %d, held %d", res, b.Depth(), b.Held())
				}
				if via == "http" && (len(res.Reasons) != 1 || res.Reasons["invalid_target"] != 1) {
					t.Fatalf("reasons %v", res.Reasons)
				}
				if n := strings.Count(logs.String(), "rejected by the core"); n != 1 {
					t.Fatalf("%d rejections logged, want 1", n)
				}
			})
		}
	}
}

// TestOneHeldObservationStopsNewOnes: a single held observation is enough for
// the buffer to take no further local-store ones.
func TestOneHeldObservationStopsNewOnes(t *testing.T) {
	b := open(t, t.TempDir(), key(t), clock.NewFake(t0), nil)
	mustEnqueue(t, b, obs(0))
	flush(t, b, direct(t, switchedOff(0)), 0)
	if b.Held() != 1 {
		t.Fatalf("held %d", b.Held())
	}
	if err := b.Enqueue(context.Background(), []submit.Observation{obs(1)}); !errors.Is(err, submit.ErrWithheld) || b.Depth() != 0 {
		t.Fatalf("%v, depth %d", err, b.Depth())
	}
}

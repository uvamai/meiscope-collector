package runner

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/scope"
)

// TestBlockedSearchPortOverrideLogs: an ordinary target on a port that a
// search is blocked from probing is an override, and the run leaves a log
// entry for it. An ordinary target on any other port leaves none.
func TestBlockedSearchPortOverrideLogs(t *testing.T) {
	sc := testScope(scope.Target{Host: "127.0.0.1", Port: 502})
	sc.Policy.DryRun = true
	var buf bytes.Buffer
	s := &sink{}
	if _, err := New(Options{Logger: slog.New(slog.NewTextHandler(&buf, nil))}).Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "port blocked for searches") {
		t.Fatalf("no override log entry: %s", buf.String())
	}

	sc2 := testScope(scope.Target{Host: "127.0.0.1", Port: 443})
	sc2.Policy.DryRun = true
	var buf2 bytes.Buffer
	if _, err := New(Options{Logger: slog.New(slog.NewTextHandler(&buf2, nil))}).Run(context.Background(), sc2, (&sink{}).emit); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf2.String(), "port blocked for searches") {
		t.Fatalf("unblocked port logged as an override: %s", buf2.String())
	}
}

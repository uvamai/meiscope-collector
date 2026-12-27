package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/submit/submittest"
)

// TestSkippedOwnedDomainsLogIsBounded: 20 lines and one summary, however many
// domains the core lists that cannot be queried, and a long one is cut.
func TestSkippedOwnedDomainsLogIsBounded(t *testing.T) {
	core, err := submittest.NewCore()
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	domains := []string{"owned.example"}
	for range 300 {
		domains = append(domains, strings.Repeat("x", 5000))
	}
	core.SetDomains(domains...)
	sub, err := submit.New(core.URL, core.Client(), privacy.Full())
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	got, err := ownedDomains(context.Background(), sub, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil || len(got) != 1 {
		t.Fatalf("%v, %v", got, err)
	}
	if n := strings.Count(logs.String(), "\n"); n != 21 || logs.Len() > 20_000 || !strings.Contains(logs.String(), "skipped=300") {
		t.Fatalf("%d lines, %d bytes", n, logs.Len())
	}
}

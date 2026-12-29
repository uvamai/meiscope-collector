package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// TestCTPollReadsNothingInMetadataOnly: a clear collector whose tenant is in
// metadata-only mode does not read the CT logs at all. The nil poller would
// panic if polling were reached.
func TestCTPollReadsNothingInMetadataOnly(t *testing.T) {
	d := dmFor(privacy.Full(), &bytes.Buffer{})
	noteState(d, coreModeMetadataOnly)
	err := pollOnce(context.Background(), nil, ct.NewState(), "", d, nil, "", io.Discard, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if !errors.Is(err, errModeMetadataOnly) {
		t.Fatalf("polling was not refused: %v", err)
	}
}

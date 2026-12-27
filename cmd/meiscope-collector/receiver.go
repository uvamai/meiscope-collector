package main

import (
	"context"
	"fmt"
	"io"

	"github.com/uvamai/meiscope-collector/internal/adapter/osquery"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/receiver"
)

// receiverCmd runs the optional log-push receiver. It is off unless
// MEISCOPE_RECEIVER_ENABLED=true and binds only to loopback or a private
// address (internal/receiver).
func receiverCmd(ctx context.Context, args []string, stderr io.Writer, getenv func(string) string, deps adapterDeps) (err error) {
	if len(args) != 1 || args[0] != "run" {
		return plain("usage: receiver run")
	}
	cfg, err := platform.LoadConfig(getenv)
	if err != nil {
		return err
	}
	log, shown, err := newLog(stderr, cfg, getenv)
	if err != nil {
		return err
	}
	defer func() { shown.lastError(&err) }()
	rc, err := receiver.LoadConfig(getenv)
	if err != nil {
		return err
	}
	rc.Log = log
	policy, _, release, err := holdMode(ctx, getenv)
	if err != nil {
		return err
	}
	shown.set(policy)
	defer release()
	creds, err := deps.creds(getenv)
	if err != nil {
		return err
	}
	r, err := receiver.New(rc, creds, deps.clk, osquery.ValidateEvent)
	if err != nil {
		return err
	}
	log.Info("log-push receiver starting", "addr", rc.Addr, "spool", rc.Dir)
	if err := r.Serve(ctx); err != nil {
		return fmt.Errorf("receiver: %w", err)
	}
	return nil
}

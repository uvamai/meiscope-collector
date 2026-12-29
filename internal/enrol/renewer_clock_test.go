package enrol_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
)

// setClock is a clock that somebody sets: after wait number n, counted from 1,
// set may move it. A wait itself counts running time, as a real one does.
type setClock struct {
	*clock.Fake
	waits []time.Duration
	set   func(n int)
}

func (c *setClock) Sleep(ctx context.Context, d time.Duration) error {
	if err := c.Fake.Sleep(ctx, d); err != nil {
		return err
	}
	c.waits = append(c.waits, d)
	c.set(len(c.waits))
	return ctx.Err()
}

type clockRun struct {
	clk    *setClock
	core   *enroltest.Core
	store  *identity.Store
	r      *enrol.Renewer
	log    bytes.Buffer
	cancel context.CancelFunc
	ctx    context.Context
}

func newClockRun(t *testing.T) *clockRun {
	t.Helper()
	c := &clockRun{core: enroltest.NewCore(t), clk: &setClock{Fake: clock.NewFake(time.Now().Truncate(time.Second))}}
	c.core.SetNow(c.clk.Now)
	c.store, c.r = enrolled(t, c.core, c.clk)
	c.r.Log = slog.New(slog.NewTextHandler(&c.log, nil))
	c.ctx, c.cancel = context.WithCancel(context.Background())
	t.Cleanup(c.cancel)
	return c
}

func (c *clockRun) renewals() int { return c.core.Requests(enrol.CertificatePath) }

// A wait of weeks would not notice that the clock of the host was corrected, or
// that the host stood still.
func TestRenewerLooksAtTheClockEveryHour(t *testing.T) {
	c := newClockRun(t)
	first := c.store.NotAfter()
	c.clk.set = func(n int) {
		switch n {
		case 5:
			if c.renewals() != 0 {
				t.Error("renewed too early")
			}
			c.clk.Advance(c.store.RenewAt().Sub(c.clk.Now())) // corrected
		case 6:
			c.cancel()
		}
	}
	if err := c.r.Run(c.ctx); err != nil {
		t.Fatal(err)
	}
	for _, w := range c.clk.waits {
		if w > time.Hour {
			t.Fatalf("waits %v, want at most an hour each", c.clk.waits)
		}
	}
	if c.renewals() != 1 || !c.store.NotAfter().After(first) {
		t.Fatalf("%d renewals after the clock was corrected, want 1", c.renewals())
	}
}

// A clock that is wrong for a moment, for example until the host has asked its
// time server, must not end the collector for good.
func TestRenewerOutlastsAWrongClock(t *testing.T) {
	c := newClockRun(t)
	wrong := 365 * 24 * time.Hour
	c.clk.set = func(n int) {
		switch n {
		case 2:
			c.clk.Advance(wrong)
		case 3:
			c.clk.Advance(-wrong)
		case 6:
			c.cancel()
		}
	}
	if err := c.r.Run(c.ctx); err != nil || c.r.Status().Expired {
		t.Fatalf("%v, status %+v", err, c.r.Status())
	}
	if c.renewals() != 0 {
		t.Fatalf("%d renewals", c.renewals())
	}
	if n := strings.Count(c.log.String(), "level=WARN"); n != 1 {
		t.Fatalf("%d warnings, want one:\n%s", n, c.log.String())
	}
}

// When the clock stays there, the certificate has expired: the next look says so.
func TestRenewerBelievesTheClockAtTheSecondLook(t *testing.T) {
	c := newClockRun(t)
	c.clk.set = func(n int) {
		if n == 2 {
			c.clk.Advance(365 * 24 * time.Hour)
		}
		if n > 10 {
			c.cancel()
		}
	}
	if err := c.r.Run(c.ctx); !errors.Is(err, enrol.ErrExpired) || !c.r.Status().Expired {
		t.Fatalf("%v, status %+v", err, c.r.Status())
	}
	if len(c.clk.waits) != 3 || c.clk.waits[2] != time.Hour || c.renewals() != 0 {
		t.Fatalf("waits %v, %d renewals", c.clk.waits, c.renewals())
	}
}

// An expiry that the waits lead up to is no surprise and ends the run at once.
func TestRenewerRunStopsAtTheExpiry(t *testing.T) {
	c := newClockRun(t)
	c.core.Fail(enrol.CertificatePath, http.StatusServiceUnavailable)
	c.clk.set = func(n int) {
		if n > 5000 {
			t.Error("never reported the expiry")
			c.cancel()
		}
	}
	if err := c.r.Run(c.ctx); !errors.Is(err, enrol.ErrExpired) || !c.clk.Now().Equal(c.store.NotAfter()) {
		t.Fatalf("%v at %v, the certificate expired at %v", err, c.clk.Now(), c.store.NotAfter())
	}
}

// A renewed certificate that waits for its use is used, and at once: it is good
// whatever happened to the old one.
func TestRenewerUsesTheSavedOneAfterAJump(t *testing.T) {
	c := newClockRun(t)
	c.r.SaveFirst = true
	c.core.Lifetime = 90 * 24 * time.Hour // of the next one
	c.clk.set = func(n int) {
		switch n {
		case 1:
			c.clk.Advance(c.store.RenewAt().Sub(c.clk.Now())) // the next Step saves one
		case 2:
			if c.renewals() != 1 || c.store.Generation() != 1 {
				t.Errorf("%d renewals, generation %d: want one that is saved and not used", c.renewals(), c.store.Generation())
			}
			c.clk.Advance(c.store.NotAfter().Sub(c.clk.Now()))
		case 3:
			c.cancel()
		}
	}
	if err := c.r.Run(c.ctx); err != nil {
		t.Fatal(err)
	}
	if c.store.Generation() != 2 || c.clk.waits[2] > enrol.UseAfter {
		t.Fatalf("generation %d, waits %v\n%s", c.store.Generation(), c.clk.waits, c.log.String())
	}
}

// Enrolling again throws the identity away, which is good when only the clock was
// wrong.
func TestTheExpiryTextNamesTheClockFirst(t *testing.T) {
	text := enrol.ErrExpired.Error()
	clk, again := strings.Index(text, "check the clock of this host first"), strings.Index(text, "enrol again")
	if clk < 0 || again < clk {
		t.Error(text)
	}
}

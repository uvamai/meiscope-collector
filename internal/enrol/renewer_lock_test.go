package enrol_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// TestARenewalInTheWrongOrderIsTriedAgain: a process that holds a lock which
// comes after the identity's cannot store a renewed certificate. That is
// reported and tried again like every other failure; it never ends the
// renewals.
func TestARenewalInTheWrongOrderIsTriedAgain(t *testing.T) {
	core := enroltest.NewCore(t)
	clk := clock.NewFake(time.Now().Truncate(time.Second))
	core.SetNow(clk.Now)
	store, r := enrolled(t, core, clk)
	clk.Advance(store.RenewAt().Sub(clk.Now()))
	old := store.NotAfter()

	d, err := statedir.Open(store.Dir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	later, err := d.Lock(context.Background(), statedir.CredentialsLock, statedir.Exclusive, 0)
	if err != nil {
		t.Fatal(err)
	}
	wait, err := r.Step(context.Background())
	if err != nil || wait <= 0 || wait > time.Minute {
		t.Errorf("wait %v, %v", wait, err)
	}
	if st := r.Status(); st.Failures != 1 || !strings.Contains(st.LastError, statedir.ErrOrder.Error()) || !store.NotAfter().Equal(old) {
		t.Errorf("status %+v", st)
	}
	if err := later.Unlock(); err != nil {
		t.Fatal(err)
	}
	clk.Advance(wait)
	if _, err := r.Step(context.Background()); err != nil || !store.NotAfter().After(old) || r.Status().Failures != 0 {
		t.Errorf("not renewed afterwards: %v, %+v", err, r.Status())
	}
}

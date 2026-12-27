package statedir

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestLockOrder tries every pair of the locks.
func TestLockOrder(t *testing.T) {
	d, _ := openTest(t)
	other, _ := openTest(t)
	ctx := context.Background()
	if got := strings.Join(LockFiles(), " "); got != "privacy.lock data.lock credentials.lock adapters.lock" {
		t.Fatal(got)
	}
	for i, first := range LockFiles() {
		for j, second := range LockFiles() {
			a, err := d.Lock(ctx, first, Shared, 0)
			must(t, err)
			start := time.Now()
			b, err := d.Lock(ctx, second, Shared, time.Minute)
			if err == nil {
				must(t, b.Unlock())
			}
			pair := []string{first, second}
			bad := i > j || slices.Equal(pair, []string{CredentialsLock, AdaptersLock})
			if errors.Is(err, ErrOrder) != bad || !bad && err != nil {
				t.Errorf("%s: %v", pair, err)
			}
			if bad && (!strings.Contains(err.Error(), first) || time.Since(start) > 10*time.Second) {
				t.Errorf("%s: %v after %s", pair, err, time.Since(start))
			}
			// Neither another directory nor a lock outside the order counts.
			c, err := other.Lock(ctx, second, Shared, 0)
			must(t, err, c.Unlock())
			c, err = d.Lock(ctx, "identity.lock", Exclusive, 0)
			must(t, err, c.Unlock(), a.Unlock())
			// What was given back does not count either.
			b, err = d.Lock(ctx, second, Shared, 0)
			must(t, err, b.Unlock())
		}
	}
	if len(held.locks) != 0 {
		t.Errorf("%d locks are still noted", len(held.locks))
	}
}

// TestLockOrderIsOfTheProcess: a process that keeps data.lock while it runs
// cannot take privacy.lock in any goroutine before it gives data.lock back.
func TestLockOrderIsOfTheProcess(t *testing.T) {
	d, _ := openTest(t)
	inAnother := func() error {
		done := make(chan error)
		go func() {
			l, err := d.Lock(context.Background(), PrivacyLock, Shared, 0)
			if err == nil {
				err = l.Unlock()
			}
			done <- err
		}()
		return <-done
	}
	l, err := d.Lock(context.Background(), DataLock, Exclusive, 0)
	must(t, err)
	if err := inAnother(); !errors.Is(err, ErrOrder) {
		t.Errorf("while data.lock is held: %v", err)
	}
	must(t, l.Unlock(), inAnother())
}

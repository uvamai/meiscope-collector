package statedir

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestLockOrder tries every pair of the locks.
func TestLockOrder(t *testing.T) {
	d, _ := openTest(t)
	other, _ := openTest(t)
	ctx := context.Background()
	if got := strings.Join(LockFiles(), " "); got != "privacy.lock data.lock identity.lock credentials.lock adapters.lock" {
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
			c, err = d.Lock(ctx, "other.lock", Exclusive, 0)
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

// TestTheServiceTakesNoLaterLock: the service renews its certificate while it
// runs, for which it needs identity.lock. It can do so with the two locks that
// it keeps, and could not with one of the last two.
func TestTheServiceTakesNoLaterLock(t *testing.T) {
	d, _ := openTest(t)
	ctx := context.Background()
	mode, err := d.Lock(ctx, PrivacyLock, Shared, 0)
	must(t, err)
	data, err := d.Lock(ctx, DataLock, Exclusive, 0)
	must(t, err)
	renewal, err := d.Lock(ctx, IdentityLock, Exclusive, 0)
	must(t, err, renewal.Unlock())
	for _, name := range []string{CredentialsLock, AdaptersLock} {
		l, err := d.Lock(ctx, name, Exclusive, 0)
		must(t, err)
		if _, err := d.Lock(ctx, IdentityLock, Exclusive, time.Minute); !errors.Is(err, ErrOrder) {
			t.Errorf("with %s: %v", name, err)
		}
		must(t, l.Unlock())
	}
	must(t, data.Unlock(), mode.Unlock())
}

// TestALockThatWasRemoved: whoever waited for the removed file must not get a
// lock that nobody else sees.
func TestALockThatWasRemoved(t *testing.T) {
	d, dir := openTest(t)
	f, err := d.openLock("x.lock")
	must(t, err, os.Remove(filepath.Join(dir, "x.lock")))
	defer func() { _ = f.Close() }()
	if again, err := d.check(f, "x.lock", useLock); err != nil || !again {
		t.Errorf("removed: %v, %v", again, err)
	}
	l, err := d.Lock(context.Background(), "x.lock", Exclusive, 0)
	must(t, err)
	defer func() { _ = l.Unlock() }()
	if again, err := d.check(f, "x.lock", useLock); err != nil || !again {
		t.Errorf("made anew: %v, %v", again, err)
	}
}

// TestALockRemovedByItsHolder: one that opened the file before it was removed
// gets the lock on it afterwards, and must not take that for the lock of the
// file that has the name by then.
func TestALockRemovedByItsHolder(t *testing.T) {
	d, dir := openTest(t)
	var holders, both atomic.Int32
	var wg sync.WaitGroup
	end := time.Now().Add(2 * time.Second)
	for range 8 {
		wg.Go(func() {
			for time.Now().Before(end) {
				l, err := d.Lock(context.Background(), "x.lock", Exclusive, 0)
				if err != nil {
					continue // taken, or changing all the time
				}
				if holders.Add(1) > 1 {
					both.Add(1)
				}
				time.Sleep(10 * time.Microsecond)
				holders.Add(-1)
				_ = os.Remove(filepath.Join(dir, "x.lock"))
				_ = l.Unlock()
			}
		})
	}
	wg.Wait()
	if n := both.Load(); n != 0 {
		t.Errorf("two holders at the same time, %d times", n)
	}
}

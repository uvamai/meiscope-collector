package receiver_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/adapter/osquery"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/receiver"
)

// countingCreds is a source that counts its reads and can be made to fail,
// to change its value or to wait.
type countingCreds struct {
	mu    sync.Mutex
	value string
	err   error
	reads int
	wait  chan struct{} // when set, Get waits for it or for ctx
}

func (c *countingCreds) set(value string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.value, c.err = value, err
}

func (c *countingCreds) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

func (c *countingCreds) Get(ctx context.Context, _ string) (credential.Secret, error) {
	c.mu.Lock()
	c.reads++
	value, err, wait := c.value, c.err, c.wait
	c.mu.Unlock()
	if wait != nil {
		select {
		case <-wait:
		case <-ctx.Done():
			return credential.Secret{}, ctx.Err()
		}
	}
	if err != nil {
		return credential.Secret{}, err
	}
	return credential.NewSecret(value), nil
}

func countingReceiver(t *testing.T, c *countingCreds) (http.Handler, *clock.Fake) {
	t.Helper()
	clk := clock.NewFake(t0)
	r, err := receiver.New(receiver.Config{Enabled: true, Addr: "127.0.0.1:9100", Dir: t.TempDir(), TokenRef: "push_token", RatePerSecond: 1000, Burst: 1000}, c, clk, osquery.ValidateEvent)
	if err != nil {
		t.Fatal(err)
	}
	return r.Handler(), clk
}

// TestCallersDoNotDriveTheCredentialSource: however many requests arrive,
// with or without a token, the source is read at most once per hold time.
func TestCallersDoNotDriveTheCredentialSource(t *testing.T) {
	c := &countingCreds{value: token}
	h, clk := countingReceiver(t, c)
	for range 50 {
		if got := post(t, h, "wrong", event("/a.pem")); got != http.StatusUnauthorized {
			t.Fatalf("wrong token: %d", got)
		}
	}
	if got := post(t, h, token, event("/a.pem")); got != http.StatusNoContent {
		t.Fatalf("right token: %d", got)
	}
	if n := c.count(); n != 1 {
		t.Fatalf("%d reads for 51 requests, want 1", n)
	}
	clk.Advance(59 * time.Second)
	_ = post(t, h, "wrong", "")
	if n := c.count(); n != 1 {
		t.Fatalf("%d reads within the hold time, want 1", n)
	}
	clk.Advance(time.Second)
	_ = post(t, h, "wrong", "")
	if n := c.count(); n != 2 {
		t.Fatalf("%d reads after the hold time, want 2", n)
	}
}

// TestNoReadWithoutABearerToken: a request that carries no bearer token is
// refused before the source is asked at all.
func TestNoReadWithoutABearerToken(t *testing.T) {
	c := &countingCreds{value: token}
	h, _ := countingReceiver(t, c)
	for _, v := range []string{"", "Bearer", "Bearer ", "Bearer  ", "bearer " + token, "Basic " + token, token} {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(event("/a.pem")))
		if v != "" {
			req.Header.Set("Authorization", v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization %q: %d, want 401", v, rec.Code)
		}
	}
	if n := c.count(); n != 0 {
		t.Fatalf("%d reads, want none", n)
	}
}

// TestAChangedTokenTakesOverAndAFailedReadKeepsNoOldOne: the token read last
// is used for the hold time only. When it cannot be read again the receiver
// answers 503; it does not go on with the old one.
func TestAChangedTokenTakesOverAndAFailedReadKeepsNoOldOne(t *testing.T) {
	c := &countingCreds{value: token}
	h, clk := countingReceiver(t, c)
	want := func(what, tok string, code int) {
		t.Helper()
		if got := post(t, h, tok, event("/a.pem")); got != code {
			t.Errorf("%s: %d, want %d", what, got, code)
		}
	}
	want("first token", token, 204)
	c.set("second-synthetic-token", nil)
	clk.Advance(time.Minute)
	want("the replaced token", token, 401)
	want("the new token", "second-synthetic-token", 204)

	c.set("", errors.New("source is down"))
	clk.Advance(time.Minute)
	want("source down", "second-synthetic-token", 503)
	n := c.count()
	for range 20 {
		want("source still down", "second-synthetic-token", 503)
	}
	if c.count() != n {
		t.Errorf("%d reads during the pause after a failure, want none", c.count()-n)
	}
	c.set("second-synthetic-token", nil)
	clk.Advance(14 * time.Second)
	want("pause not over", "second-synthetic-token", 503)
	clk.Advance(time.Second)
	want("source back", "second-synthetic-token", 204)

	c.set("", nil) // an empty value is no token
	clk.Advance(time.Minute)
	want("empty value", "second-synthetic-token", 503)
}

// TestAClockSetBackReadsAgain: a token is not held longer because the clock
// of the host was set back.
func TestAClockSetBackReadsAgain(t *testing.T) {
	c := &countingCreds{value: token}
	h, clk := countingReceiver(t, c)
	_ = post(t, h, token, event("/a.pem"))
	c.set("second-synthetic-token", nil)
	clk.Advance(-time.Hour)
	if got := post(t, h, token, event("/a.pem")); got != http.StatusUnauthorized {
		t.Fatalf("the replaced token after the clock was set back: %d", got)
	}
}

// TestACallerThatLeavesDoesNotFailTheRead: the read serves every caller, so
// it does not end with the request that started it, and concurrent requests
// share it.
func TestACallerThatLeavesDoesNotFailTheRead(t *testing.T) {
	c := &countingCreds{value: token, wait: make(chan struct{})}
	h, _ := countingReceiver(t, c)
	ctx, leave := context.WithCancel(context.Background())
	codes := make(chan int, 9)
	send := func(ctx context.Context) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(event("/a.pem"))).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		codes <- rec.Code
	}
	go send(ctx)
	for c.count() == 0 {
		time.Sleep(time.Millisecond)
	}
	leave()
	for range 8 {
		go send(context.Background())
	}
	time.Sleep(20 * time.Millisecond)
	close(c.wait)
	for range 9 {
		if got := <-codes; got != http.StatusNoContent {
			t.Errorf("status %d, want 204", got)
		}
	}
	if n := c.count(); n != 1 {
		t.Errorf("%d reads for 9 concurrent requests, want 1", n)
	}
}

package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// lookup runs "privacy lookup" with the given list and arguments, and returns
// what it wrote to standard output and standard error.
func lookup(t *testing.T, dir string, list string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return privacyRunBoth(t, map[string]string{envStateDir: dir}, strings.NewReader(list),
		append([]string{"lookup", "--names", "-"}, args...)...)
}

func TestLookupHostsAndValues(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	key, prev := privacy.NewKey(), privacy.NewKey()
	storeCredentials(t, dir, fmt.Sprintf(`{"hostname_key":%q,"hostname_key_previous":%q}`, key.Text(), prev.Text()))

	list := strings.Join([]string{
		"example.com",
		"example.com\t/etc/ssl/cert.pem",
		"example.com\tCustomStore/My",
		"not a host !!!",
	}, "\n") + "\n"
	stdout, stderr, err := lookup(t, dir, list)
	if err != nil {
		t.Fatalf("lookup: %v\n%s", err, stderr)
	}
	kProbe, _ := key.HashHost("example.com")
	kAdapter, _ := key.HashAdapterHost("example.com")
	pProbe, _ := prev.HashHost("example.com")
	pAdapter, _ := prev.HashAdapterHost("example.com")
	kPath, _ := key.HashPath("example.com", "/etc/ssl/cert.pem")
	pPath, _ := prev.HashPath("example.com", "/etc/ssl/cert.pem")
	kStore, _ := key.MaskStore("example.com", "CustomStore/My")
	pStore, _ := prev.MaskStore("example.com", "CustomStore/My")
	want := strings.Join([]string{
		kProbe + "\texample.com\tprobe\tcurrent",
		kAdapter + "\texample.com\tadapter\tcurrent",
		pProbe + "\texample.com\tprobe\tprevious",
		pAdapter + "\texample.com\tadapter\tprevious",
		kPath + "\t/etc/ssl/cert.pem\tpath\tcurrent",
		pPath + "\t/etc/ssl/cert.pem\tpath\tprevious",
		kStore + "\tCustomStore/My\tstore\tcurrent",
		pStore + "\tCustomStore/My\tstore\tprevious",
	}, "\n") + "\n"
	if stdout != want {
		t.Errorf("lookup:\n got %q\nwant %q", stdout, want)
	}
	if !strings.Contains(stderr, "1 names in the list are no host name and were skipped; first: lines 4") {
		t.Errorf("skipped note: %q", stderr)
	}
}

func TestLookupWithHashes(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	key := privacy.NewKey()
	storeCredentials(t, dir, fmt.Sprintf(`{"hostname_key":%q}`, key.Text()))

	probe, _ := key.HashHost("example.com")
	list := "example.com\nother.example\n"
	stdout, stderr, err := lookup(t, dir, list, probe)
	if err != nil {
		t.Fatalf("lookup: %v\n%s", err, stderr)
	}
	if stdout != probe+"\texample.com\tprobe\tcurrent\n" {
		t.Errorf("only the match:\n%q", stdout)
	}
	if !strings.Contains(stderr, "1 of 1 hashes found") {
		t.Errorf("found note: %q", stderr)
	}

	missing, _ := key.HashHost("nope.example")
	_, stderr, err = lookup(t, dir, list, missing)
	if err == nil || !strings.Contains(err.Error(), "not in this list, or hashed with a key that is not here") {
		t.Fatalf("missing: %v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "0 of 1 hashes found") {
		t.Errorf("found note: %q", stderr)
	}
}

func TestLookupRefusesANonHashByPosition(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	storeCredentials(t, dir, fmt.Sprintf(`{"hostname_key":%q}`, privacy.NewKey().Text()))
	_, _, err := lookup(t, dir, "example.com\n", "not-a-hash", "another")
	if err == nil || !strings.Contains(err.Error(), "an argument is not a hash") {
		t.Fatalf("bad hash: %v", err)
	}
}

func TestLookupWithoutKeysAndAfterDisable(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	_, _, err := lookup(t, dir, "example.com\n")
	if err == nil || !strings.Contains(err.Error(), "no hostname key was found here") {
		t.Fatalf("no keys: %v", err)
	}

	prev := privacy.NewKey()
	storeCredentials(t, dir, fmt.Sprintf(`{"hostname_key_previous":%q}`, prev.Text()))
	stdout, stderr, err := lookup(t, dir, "example.com\n")
	if err != nil {
		t.Fatalf("after disable: %v\n%s", err, stderr)
	}
	pProbe, _ := prev.HashHost("example.com")
	pAdapter, _ := prev.HashAdapterHost("example.com")
	want := pProbe + "\texample.com\tprobe\tprevious\n" +
		pAdapter + "\texample.com\tadapter\tprevious\n"
	if stdout != want {
		t.Errorf("after disable:\n got %q\nwant %q", stdout, want)
	}
}

func TestLookupLimits(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	storeCredentials(t, dir, fmt.Sprintf(`{"hostname_key":%q}`, privacy.NewKey().Text()))

	// A line over the limit is refused.
	long := strings.Repeat("a", 4097)
	if _, _, err := lookup(t, dir, long+"\n"); err == nil || !strings.Contains(err.Error(), "longer than 4096 bytes") {
		t.Errorf("long line: %v", err)
	}
	// More hashes than the limit are refused.
	hashes := make([]string, 1001)
	for i := range hashes {
		hashes[i] = "h1:" + strings.Repeat("a", 52)
	}
	if _, _, err := lookup(t, dir, "example.com\n", hashes...); err == nil || !strings.Contains(err.Error(), "at most 1000 hashes") {
		t.Errorf("too many hashes: %v", err)
	}
}

func TestLookupDoesNotTouchTheCoreOrAskForTheMode(t *testing.T) {
	dir := newEnrolledFixture(t, clock.System{}, 0).dir
	key := privacy.NewKey()
	storeCredentials(t, dir, fmt.Sprintf(`{"hostname_key":%q}`, key.Text()))
	// The mode is not offered, and no setting names it: lookup still works.
	stdout, _, err := lookup(t, dir, "example.com\n")
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if !strings.Contains(stdout, "\texample.com\tprobe\tcurrent\n") {
		t.Errorf("lookup:\n%q", stdout)
	}
}

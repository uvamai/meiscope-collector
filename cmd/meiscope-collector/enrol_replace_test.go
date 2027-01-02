package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/enrol/enroltest"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/scanstate"
)

const enrolPath = "/collector/v1/enrol"

// enrolled enrols a collector with the fake core getenv names and gives
// back its state directory.
func enrolled(t *testing.T, getenv func(string) string) string {
	t.Helper()
	if _, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_first"); err != nil {
		t.Fatalf("first enrol: %v (stderr %q)", err, errOut)
	}
	return getenv(envStateDir)
}

// writeData puts account data of the first collector into dir.
func writeData(t *testing.T, dir string, pause []byte) map[string][]byte {
	t.Helper()
	data := map[string][]byte{
		scopeVersionsFile:  []byte(`{"old":"scope versions"}`),
		searchFile:         []byte(`{"old":"search"}`),
		ctStateFile:        []byte(`{"old":"ct"}`),
		scanstate.FileName: pause,
	}
	for n, b := range data {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return data
}

// snapshot reads every regular file of dir that is not a lock or a temporary.
func snapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string][]byte{}
	for _, e := range es {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), ".lock") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // a test reads its own temporary directory
		if err != nil {
			t.Fatal(err)
		}
		m[e.Name()] = b
	}
	return m
}

func asideNames(m map[string][]byte) []string {
	var out []string
	for n := range m {
		if strings.HasPrefix(n, identity.AsidePrefix) {
			out = append(out, n)
		}
	}
	return out
}

// TestEnrolReplaceSameCollector: a re-register request gives the same
// collector id, so its data stays; the certificate is new and the old key is
// gone from the disk.
func TestEnrolReplaceSameCollector(t *testing.T) {
	core := enroltest.NewCore(t)
	getenv := enrolEnv(core, t.TempDir())
	dir := enrolled(t, getenv)
	data := writeData(t, dir, scanstate.LocalStop())
	before := snapshot(t, dir)

	out, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_again", "--replace")
	if err != nil {
		t.Fatalf("enrol --replace: %v (stderr %q)", err, errOut)
	}
	if !strings.Contains(out, "replaced the identity of collector "+enroltest.CollectorID) || strings.Contains(out, "another collector") {
		t.Fatalf("stdout %q", out)
	}
	if strings.Contains(out+errOut, "mse1_again") {
		t.Fatal("the code was printed")
	}
	after := snapshot(t, dir)
	for n, b := range data {
		if !bytes.Equal(after[n], b) {
			t.Errorf("%s changed under the same collector", n)
		}
	}
	if bytes.Equal(after["identity.pem"], before["identity.pem"]) {
		t.Fatal("no new certificate")
	}
	for _, n := range asideNames(after) {
		if strings.HasSuffix(n, ".identity.pem") || bytes.Contains(after[n], []byte("PRIVATE KEY")) {
			t.Errorf("the old key is still on the disk in %s", n)
		}
	}
	s, err := identity.Load(dir)
	if err != nil || s.CollectorID() != enroltest.CollectorID {
		t.Fatalf("load: %v", err)
	}
}

// TestEnrolReplaceAnotherCollector: under another collector id nothing of the
// old account reaches the new one; a person's stop holds on.
func TestEnrolReplaceAnotherCollector(t *testing.T) {
	core := enroltest.NewCore(t)
	getenv := enrolEnv(core, t.TempDir())
	dir := enrolled(t, getenv)
	data := writeData(t, dir, scanstate.LocalStop())
	core.ID = "c0ffee00-0000-4000-8000-000000000002"

	out, errOut, err := runEnrol(t, getenv, "", "--token", "mse1_other", "--replace")
	if err != nil {
		t.Fatalf("enrol --replace: %v (stderr %q)", err, errOut)
	}
	if !strings.Contains(out, "another collector") || !strings.Contains(out, "the local stop holds on") {
		t.Fatalf("stdout %q", out)
	}
	after := snapshot(t, dir)
	for n, b := range data {
		if n == scanstate.FileName {
			continue
		}
		if _, ok := after[n]; ok {
			t.Errorf("%s of the old collector is still in use", n)
		}
		found := false
		for _, a := range asideNames(after) {
			found = found || (strings.HasSuffix(a, "."+n) && bytes.Equal(after[a], b))
		}
		if !found {
			t.Errorf("%s was not put aside", n)
		}
	}
	if !bytes.Equal(after[scanstate.FileName], scanstate.LocalStop()) {
		t.Errorf("pause.json is %q, want only the local stop", after[scanstate.FileName])
	}
	s, err := identity.Load(dir)
	if err != nil || s.CollectorID() != core.ID {
		t.Fatalf("load: %v", err)
	}
}

// TestEnrolReplaceWithoutAStop: no local stop, so no pause.json is made.
func TestEnrolReplaceWithoutAStop(t *testing.T) {
	core := enroltest.NewCore(t)
	getenv := enrolEnv(core, t.TempDir())
	dir := enrolled(t, getenv)
	core.ID = "c0ffee00-0000-4000-8000-000000000003"
	if out, _, err := runEnrol(t, getenv, "", "--token", "mse1_other", "--replace"); err != nil || strings.Contains(out, "local stop") {
		t.Fatalf("enrol --replace: %v, %q", err, out)
	}
	if _, err := os.Lstat(filepath.Join(dir, scanstate.FileName)); !os.IsNotExist(err) {
		t.Fatalf("pause.json: %v", err)
	}
}

// TestEnrolReplaceRefusesDataOutsideTheStateDir: such a setting is refused
// before the code reaches the core, and nothing changes.
func TestEnrolReplaceRefusesDataOutsideTheStateDir(t *testing.T) {
	core := enroltest.NewCore(t)
	base := enrolEnv(core, t.TempDir())
	dir := enrolled(t, base)
	before := snapshot(t, dir)
	n := core.Requests(enrolPath)
	outside := filepath.Join(t.TempDir(), "scope-versions.json")
	for _, v := range []string{envScopeState, "MEISCOPE_BUFFER_DIR"} {
		getenv := func(k string) string {
			if k == v {
				return outside
			}
			return base(k)
		}
		_, _, err := runEnrol(t, getenv, "", "--token", "mse1_x", "--replace")
		if err == nil || !strings.Contains(err.Error(), v) || !strings.Contains(err.Error(), "not used") {
			t.Errorf("%s outside: %v", v, err)
		}
	}
	if core.Requests(enrolPath) != n {
		t.Fatal("the code reached the core")
	}
	if !equalFiles(before, snapshot(t, dir)) {
		t.Fatal("the state directory changed")
	}
}

// TestEnrolReplaceRefusedLeavesTheOldIdentity: a refused or unanswered code
// changes nothing.
func TestEnrolReplaceRefusedLeavesTheOldIdentity(t *testing.T) {
	core := enroltest.NewCore(t)
	getenv := enrolEnv(core, t.TempDir())
	dir := enrolled(t, getenv)
	writeData(t, dir, []byte("{}\n"))
	before := snapshot(t, dir)

	if _, _, err := runEnrol(t, getenv, "", "--token", enroltest.TokenUsed, "--replace"); err == nil {
		t.Fatal("a used code replaced the identity")
	}
	if !equalFiles(before, snapshot(t, dir)) {
		t.Fatal("a refused code changed the state directory")
	}
	core.FailNext(enrolPath, 503)
	if _, _, err := runEnrol(t, getenv, "", "--token", "mse1_busy", "--replace"); err == nil {
		t.Fatal("a failed answer, and still replaced")
	}
	if got := unchanged(true); !strings.Contains(got, "was not changed") || unchanged(false) != "" {
		t.Errorf("unchanged: %q", got)
	}
	if !equalFiles(before, snapshot(t, dir)) {
		t.Fatal("a failed enrol changed the state directory")
	}
	if _, err := identity.Load(dir); err != nil {
		t.Fatal(err)
	}
}

// TestEnrolWithoutReplaceNamesIt: plain enrol stays refused on an enrolled
// server, and says how to enrol again.
func TestEnrolWithoutReplaceNamesIt(t *testing.T) {
	core := enroltest.NewCore(t)
	getenv := enrolEnv(core, t.TempDir())
	enrolled(t, getenv)
	n := core.Requests(enrolPath)
	_, _, err := runEnrol(t, getenv, "", "--token", "mse1_y")
	if err == nil || !strings.Contains(err.Error(), "enrol --replace") {
		t.Fatalf("plain enrol: %v", err)
	}
	if core.Requests(enrolPath) != n {
		t.Fatal("the code reached the core")
	}
}

// TestRunEndsAnInterruptedReplace: the service ends a replacement that a
// power loss cut off before it reads the identity, and stops on a journal it
// cannot read.
func TestRunEndsAnInterruptedReplace(t *testing.T) {
	core := enroltest.NewCore(t)
	getenv := enrolEnv(core, t.TempDir())
	dir := enrolled(t, getenv)
	want := snapshot(t, dir)
	const aside = identity.AsidePrefix + "20270102T101500Z"
	if err := os.Rename(filepath.Join(dir, "identity.pem"), filepath.Join(dir, aside+".identity.pem")); err != nil {
		t.Fatal(err)
	}
	// Cut off after the first rename: the journal names all four.
	journal := filepath.Join(dir, identity.JournalFile)
	if err := os.WriteFile(journal, []byte(`{"version":1,"aside":"`+aside+`","names":["identity.pem","ca.pem","scope-keys.json","identity.json"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env := map[string]string{envStateDir: dir}
	if err := runCmd(ctx, nil, &bytes.Buffer{}, &bytes.Buffer{}, envOf(env)); err != nil {
		t.Logf("run: %v", err)
	}
	// The run itself may add its own files (renewal.reserve); what was there
	// must be back as it was, and nothing put aside or journalled is left.
	got := snapshot(t, dir)
	for n := range got {
		if _, ok := want[n]; !ok && (strings.HasPrefix(n, identity.AsidePrefix) || n == identity.JournalFile) {
			t.Errorf("%s is left", n)
		}
	}
	for n, b := range want {
		if !bytes.Equal(got[n], b) {
			t.Fatalf("the old identity is not back: %v", changed(want, got))
		}
	}

	if err := os.WriteFile(journal, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := runCmd(ctx, nil, &bytes.Buffer{}, &bytes.Buffer{}, envOf(env))
	if err == nil || !strings.Contains(err.Error(), identity.JournalFile) {
		t.Fatalf("a journal it cannot read: %v", err)
	}
}

func equalFiles(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for n, x := range a {
		if y, ok := b[n]; !ok || !bytes.Equal(x, y) {
			return false
		}
	}
	return true
}

// changed names the files that differ between a and b.
func changed(a, b map[string][]byte) []string {
	var out []string
	for n, x := range a {
		if y, ok := b[n]; !ok || !bytes.Equal(x, y) {
			out = append(out, n)
		}
	}
	for n := range b {
		if _, ok := a[n]; !ok {
			out = append(out, n)
		}
	}
	return out
}

// TestEnrolReplaceEndsAnInterruptedOneFirst: enrol ends a replacement that was
// cut off before it sends the code, and stops there on a journal it cannot read.
func TestEnrolReplaceEndsAnInterruptedOneFirst(t *testing.T) {
	core := enroltest.NewCore(t)
	getenv := enrolEnv(core, t.TempDir())
	dir := enrolled(t, getenv)
	journal := filepath.Join(dir, identity.JournalFile)
	if err := os.WriteFile(journal, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	n := core.Requests(enrolPath)
	_, _, err := runEnrol(t, getenv, "", "--token", "mse1_z", "--replace")
	if err == nil || !strings.Contains(err.Error(), identity.JournalFile) || !strings.Contains(err.Error(), "not used") {
		t.Fatalf("enrol with a journal it cannot read: %v", err)
	}
	if core.Requests(enrolPath) != n {
		t.Fatal("the code reached the core")
	}
}

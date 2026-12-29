package main

import (
	"strings"
	"testing"
)

const events = `{"Action":"start","Package":"github.com/uvamai/meiscope-collector/internal/a"}
{"Action":"output","Package":"github.com/uvamai/meiscope-collector/internal/a","Test":"TestGood","Output":"quiet\n"}
{"Action":"pass","Package":"github.com/uvamai/meiscope-collector/internal/a","Test":"TestGood"}
{"Action":"output","Package":"github.com/uvamai/meiscope-collector/internal/a","Test":"TestLeft/out","Output":"=== RUN   TestLeft/out\n"}
{"Action":"output","Package":"github.com/uvamai/meiscope-collector/internal/a","Test":"TestLeft/out","Output":"    a_test.go:7: needs a moon\n"}
{"Action":"skip","Package":"github.com/uvamai/meiscope-collector/internal/a","Test":"TestLeft/out"}
{"Action":"pass","Package":"github.com/uvamai/meiscope-collector/internal/a"}
{"Action":"skip","Package":"github.com/uvamai/meiscope-collector/internal/none"}
`

const failure = `{"Action":"output","Package":"github.com/uvamai/meiscope-collector/internal/b","Test":"TestBad","Output":"the reason\n"}
{"Action":"fail","Package":"github.com/uvamai/meiscope-collector/internal/b","Test":"TestBad"}
`

const notBuilt = `{"ImportPath":"x","Action":"build-output","Output":"c.go:1: syntax error\n"}
{"Action":"fail","Package":"github.com/uvamai/meiscope-collector/internal/c"}
`

const ended = `{"Action":"output","Package":"github.com/uvamai/meiscope-collector/internal/d","Test":"TestEnds","Output":"last words\n"}
{"Action":"fail","Package":"github.com/uvamai/meiscope-collector/internal/d"}
`

func TestJudge(t *testing.T) {
	const listed = "internal/a TestLeft/out # why\n"
	for name, tc := range map[string]struct {
		events, list string
		left         map[string]int
		want         []string // in the error; none: no error
		printed      string
	}{
		"as listed":         {events: events, list: "# comment\n\n" + listed, printed: "1 tests passed, 1 skipped, 0 failures"},
		"new skip":          {events: events, want: []string{"skipped and not in the list: internal/a TestLeft/out"}},
		"other test listed": {events: events, list: "internal/a TestLeft # why\n", want: []string{"not in the list: internal/a TestLeft/out", "not skipped: internal/a TestLeft"}},
		"old entry":         {events: events, list: listed + "internal/a TestGood # why\n", want: []string{"in the list and not skipped: internal/a TestGood"}},
		"failure":           {events: events + failure, list: listed, want: []string{"failed: internal/b TestBad"}, printed: "the reason"},
		"not built":         {events: events + notBuilt, list: listed, want: []string{"failed: internal/c"}, printed: "syntax error"},
		"reason":            {events: events, list: listed, printed: "skipped: internal/a TestLeft/out: a_test.go:7: needs a moon\n"},
		"process ended":     {events: events + ended, list: listed, want: []string{"failed: internal/d"}, printed: "=== internal/d TestEnds (no result)\nlast words"},
		"file left out":     {events: events, list: listed + "internal/a unix_test.go # why\n", left: map[string]int{"internal/a unix_test.go": 3}, printed: "NOT RUN: 3 tests in 1 files"},
		"new file left out": {events: events, list: listed, left: map[string]int{"internal/a unix_test.go": 3}, want: []string{"not built here and not in the list: internal/a unix_test.go (3 tests)"}},
		"file is built now": {events: events, list: listed + "internal/a unix_test.go # why\n", want: []string{"in the list and not left out: internal/a unix_test.go"}},
		"nothing ran":       {want: []string{"no test passed"}},
	} {
		t.Run(name, func(t *testing.T) {
			allowed, err := readList(strings.NewReader(tc.list))
			if err != nil {
				t.Fatal(err)
			}
			var out strings.Builder
			res, err := read(strings.NewReader(tc.events), &out)
			if err != nil {
				t.Fatal(err)
			}
			res.leftOut = tc.left
			err = res.judge(allowed, &out)
			if len(tc.want) == 0 && err != nil {
				t.Errorf("error %v", err)
			}
			for _, w := range tc.want {
				if err == nil || !strings.Contains(err.Error(), w) {
					t.Errorf("error %v, want %q in it", err, w)
				}
			}
			if !strings.Contains(out.String(), tc.printed) || strings.Contains(out.String(), "quiet") {
				t.Errorf("printed %q", out.String())
			}
		})
	}
}

// TestMissing: a test that has another name now, was skipped or has only a part that
// passed is told.
func TestMissing(t *testing.T) {
	res, err := read(strings.NewReader(events+failure), &strings.Builder{})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.missing([]string{"TestGood"}); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"TestGoo", "TestLeft", "TestLeft/out", "TestBad", ""} {
		if err := res.missing([]string{"TestGood", name}); err == nil || !strings.HasSuffix(err.Error(), ": "+name) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestRunNamed(t *testing.T) {
	const pkg = module + "scripts/skipcheck"
	if err := runNamed([]string{"TestReadList", "TestMissing"}, []string{pkg}, &strings.Builder{}); err != nil {
		t.Error(err)
	}
	if err := runNamed([]string{"TestReadList", "TestMissin"}, []string{pkg}, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "TestMissin") {
		t.Errorf("a test that is not there: %v", err)
	}
}

func TestReadStopsAtOtherText(t *testing.T) {
	if _, err := read(strings.NewReader(events+"panic\n"), &strings.Builder{}); err == nil {
		t.Error("no error")
	}
}

func TestReadList(t *testing.T) {
	for _, bad := range []string{
		"internal/a TestX\n",
		"internal/a TestX #\n",
		"TestX # why\n",
		"internal/a TestX TestY # why\n",
		"internal/a TestX # why\ninternal/a TestX # again\n",
	} {
		if _, err := readList(strings.NewReader(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLeftOut(t *testing.T) {
	t.Setenv("GOOS", "windows")
	left, err := leftOut([]string{"-count=1", "-tags=", module + "internal/vault"})
	if err != nil {
		t.Fatal(err)
	}
	if n := left["internal/vault source_unix_test.go"]; len(left) != 1 || n == 0 {
		t.Errorf("left out on Windows: %v", left)
	}
	t.Setenv("GOOS", "linux")
	if left, err = leftOut([]string{module + "internal/vault"}); err != nil || len(left) != 0 {
		t.Errorf("left out on Linux: %v, %v", left, err)
	}
}

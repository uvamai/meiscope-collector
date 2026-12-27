package main

import (
	"strings"
	"testing"
)

const events = `{"Action":"start","Package":"github.com/uvamai/meiscope-collector/internal/a"}
{"Action":"output","Package":"github.com/uvamai/meiscope-collector/internal/a","Test":"TestGood","Output":"quiet\n"}
{"Action":"pass","Package":"github.com/uvamai/meiscope-collector/internal/a","Test":"TestGood"}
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

func TestJudge(t *testing.T) {
	const listed = "internal/a TestLeft/out # why\n"
	for name, tc := range map[string]struct {
		events, list string
		want         []string // in the error; none: no error
		printed      string
	}{
		"as listed":         {events: events, list: "# comment\n\n" + listed, printed: "1 tests passed, 1 skipped, 0 failures"},
		"new skip":          {events: events, want: []string{"skipped and not in the list: internal/a TestLeft/out"}},
		"other test listed": {events: events, list: "internal/a TestLeft # why\n", want: []string{"not in the list: internal/a TestLeft/out", "not skipped: internal/a TestLeft"}},
		"old entry":         {events: events, list: listed + "internal/a TestGood # why\n", want: []string{"in the list and not skipped: internal/a TestGood"}},
		"failure":           {events: events + failure, list: listed, want: []string{"failed: internal/b TestBad"}, printed: "the reason"},
		"not built":         {events: events + notBuilt, list: listed, want: []string{"failed: internal/c"}, printed: "syntax error"},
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

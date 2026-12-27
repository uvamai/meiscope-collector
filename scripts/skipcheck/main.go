// Command skipcheck runs "go test -json" and fails when a test fails, when a
// test is skipped that the list does not name, and when the list names a test
// that was not skipped. Run it from the module root:
//
//	go run ./scripts/skipcheck -list FILE -- [go test arguments ...]
//
// It prints the output of what failed and the numbers of all tests. A line of
// the list is a package, relative to the module, a test and the reason:
//
//	internal/egress TestSquidProxy # needs Docker
//
// A test that a build constraint leaves out is not skipped: go test does not
// know it. Such a test is neither counted nor reported.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const module = "github.com/uvamai/meiscope-collector/"

func main() {
	list := flag.String("list", "", "file with the tests that may be skipped")
	flag.Parse()
	if err := run(*list, flag.Args(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "skipcheck:", err)
		os.Exit(1)
	}
}

func run(list string, args []string, out io.Writer) error {
	f, err := os.Open(filepath.Clean(list))
	if err != nil {
		return err
	}
	allowed, err := readList(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", list, err)
	}
	cmd := exec.Command("go", append([]string{"test", "-json"}, args...)...) //nolint:gosec // the arguments of the caller
	cmd.Stderr = os.Stderr
	events, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	res, readErr := read(events, out)
	if readErr != nil {
		_, _ = io.Copy(io.Discard, events) // so that go test can end
	}
	return errors.Join(readErr, res.judge(allowed, out), cmd.Wait())
}

// readList returns the reasons by "package test".
func readList(r io.Reader) (map[string]string, error) {
	allowed := map[string]string{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entry, reason, _ := strings.Cut(line, " # ")
		name := strings.Fields(entry)
		reason = strings.TrimSpace(reason)
		if len(name) != 2 || reason == "" {
			return nil, fmt.Errorf("line %d is not \"package test # reason\"", n)
		}
		key := name[0] + " " + name[1]
		if _, ok := allowed[key]; ok {
			return nil, fmt.Errorf("line %d names %s again", n, key)
		}
		allowed[key] = reason
	}
	return allowed, sc.Err()
}

// event is a line of go test -json (go doc test2json).
type event struct {
	Action, Package, Test, Output string
}

type result struct {
	passed  int
	failed  []string
	skipped []string
}

// read takes the events and prints the output of each test and package that
// failed.
func read(r io.Reader, out io.Writer) (result, error) {
	var res result
	text := map[string]*strings.Builder{}
	dec := json.NewDecoder(r)
	for {
		var e event
		if err := dec.Decode(&e); errors.Is(err, io.EOF) {
			return res, nil
		} else if err != nil {
			return res, fmt.Errorf("read the output of go test: %w", err)
		}
		name := strings.TrimSpace(strings.TrimPrefix(e.Package, module) + " " + e.Test)
		switch e.Action {
		case "build-output":
			_, _ = io.WriteString(out, e.Output)
		case "output":
			if text[name] == nil {
				text[name] = &strings.Builder{}
			}
			_, _ = text[name].WriteString(e.Output)
		case "pass", "skip", "fail":
			if e.Action == "fail" {
				res.failed = append(res.failed, name)
				if b := text[name]; b != nil {
					fmt.Fprintf(out, "=== %s\n%s\n", name, b)
				}
			}
			delete(text, name)
			switch {
			case e.Test == "": // a package; "skip" says that it has no tests
			case e.Action == "pass":
				res.passed++
			case e.Action == "skip":
				res.skipped = append(res.skipped, name)
			}
		}
	}
}

// judge compares what happened with the list.
func (r result) judge(allowed map[string]string, out io.Writer) error {
	var errs []error
	for _, name := range r.failed {
		errs = append(errs, fmt.Errorf("failed: %s", name))
	}
	for _, name := range r.skipped {
		if _, ok := allowed[name]; !ok {
			errs = append(errs, fmt.Errorf("skipped and not in the list: %s", name))
		}
	}
	for name := range allowed {
		if !slices.Contains(r.skipped, name) {
			errs = append(errs, fmt.Errorf("in the list and not skipped: %s", name))
		}
	}
	slices.SortStableFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	if r.passed == 0 {
		errs = append(errs, errors.New("no test passed"))
	}
	fmt.Fprintf(out, "%d tests passed, %d skipped, %d failures of tests and packages\n", r.passed, len(r.skipped), len(r.failed))
	return errors.Join(errs...)
}

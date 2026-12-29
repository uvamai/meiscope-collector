// Command skipcheck runs "go test -json" and fails when a test fails, when a
// test is skipped that the list does not name, and when the list names a test
// that was not skipped. Run it from the module root:
//
//	go run ./scripts/skipcheck -list FILE -- [go test arguments ...]
//
// It prints the output of what failed, the reason that each skipped test gave,
// and the numbers of all tests. A line of the list is a package, relative to
// the module, a test and the reason:
//
//	internal/egress TestSquidProxy # needs Docker
//
// go test does not know a test whose file a build constraint leaves out. The
// list therefore also names each test file that is built on Linux and not
// here, and skipcheck fails when that part is not exact either:
//
//	internal/statedir unix_test.go # owners and modes
//
// With -must it runs only the tests that are named there, and each of them must
// pass: one that has another name now, or that is skipped, fails.
//
//	go run ./scripts/skipcheck -must TestA,TestB -- [go test arguments ...]
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const module = "github.com/uvamai/meiscope-collector/"

func main() {
	list := flag.String("list", "", "file with the tests that may be skipped")
	must := flag.String("must", "", "names of tests, with commas: only these run, and each must pass")
	flag.Parse()
	do := func() error { return run(*list, flag.Args(), os.Stdout) }
	if *must != "" {
		do = func() error { return runNamed(strings.Split(*must, ","), flag.Args(), os.Stdout) }
	}
	if err := do(); err != nil {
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
	left, err := leftOut(args)
	if err != nil {
		return err
	}
	res, err := goTest(args, out)
	res.leftOut = left
	return errors.Join(res.judge(allowed, out), err)
}

// runNamed runs the tests with these names and no others.
func runNamed(names, args []string, out io.Writer) error {
	res, err := goTest(append([]string{"-run=^(" + strings.Join(names, "|") + ")$"}, args...), out)
	return errors.Join(res.missing(names), res.judge(nil, out), err)
}

func goTest(args []string, out io.Writer) (result, error) {
	cmd := exec.Command("go", append([]string{"test", "-json"}, args...)...) //nolint:gosec // the arguments of the caller
	cmd.Stderr = os.Stderr
	events, err := cmd.StdoutPipe()
	if err != nil {
		return result{}, err
	}
	if err := cmd.Start(); err != nil {
		return result{}, err
	}
	res, err := read(events, out)
	if err != nil {
		_, _ = io.Copy(io.Discard, events) // so that go test can end
	}
	return res, errors.Join(err, cmd.Wait())
}

// missing names each test of names that did not pass.
func (r result) missing(names []string) error {
	var errs []error
	for _, n := range names {
		if !slices.Contains(r.good, n) {
			errs = append(errs, fmt.Errorf("did not pass, or there is no such test: %s", n))
		}
	}
	return errors.Join(errs...)
}

// leftOut returns the test files that are built on Linux and not here, by
// "package file", with the number of tests in each.
func leftOut(args []string) (map[string]int, error) {
	list := []string{"list", "-json=ImportPath,Dir,TestGoFiles,XTestGoFiles"}
	for _, a := range args {
		if strings.HasPrefix(a, "-tags=") || !strings.HasPrefix(a, "-") {
			list = append(list, a)
		}
	}
	here, err := testFiles(list)
	if err != nil {
		return nil, err
	}
	linux, err := testFiles(list, "GOOS=linux", "CGO_ENABLED=0")
	if err != nil {
		return nil, err
	}
	left := map[string]int{}
	for name, path := range linux {
		if here[name] != "" {
			continue
		}
		b, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return nil, err
		}
		left[name] = len(testFunc.FindAll(b, -1))
	}
	return left, nil
}

var testFunc = regexp.MustCompile(`(?m)^func (Test|Fuzz|Example)[^a-z]`)

// testFiles returns the paths of the test files by "package file".
func testFiles(list []string, env ...string) (map[string]string, error) {
	cmd := exec.Command("go", list...) //nolint:gosec // the arguments of the caller
	cmd.Env = append(os.Environ(), env...)
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list: %w", err)
	}
	files := map[string]string{}
	for dec := json.NewDecoder(bytes.NewReader(b)); ; {
		var p struct {
			ImportPath, Dir           string
			TestGoFiles, XTestGoFiles []string
		}
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			return files, nil
		} else if err != nil {
			return nil, fmt.Errorf("read the output of go list: %w", err)
		}
		for _, f := range slices.Concat(p.TestGoFiles, p.XTestGoFiles) {
			files[strings.TrimPrefix(p.ImportPath, module)+" "+f] = filepath.Join(p.Dir, f)
		}
	}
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
			return nil, fmt.Errorf("line %d is not \"package test # reason\" or \"package file # reason\"", n)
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
	good    []string // the tests that passed, without their package
	failed  []string
	skipped []string
	leftOut map[string]int // test files not built here, with their tests
}

// read takes the events and prints the output of each test and package that
// failed, and of each test that was skipped. When a package fails, it also
// prints the tests without a result: the process ended while they ran.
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
			if e.Action == "fail" && e.Test == "" {
				for _, open := range slices.Sorted(maps.Keys(text)) {
					if strings.HasPrefix(open, name+" ") {
						fmt.Fprintf(out, "=== %s (no result)\n%s\n", open, text[open])
						delete(text, open)
					}
				}
			}
			if e.Action == "skip" && e.Test != "" {
				fmt.Fprintf(out, "skipped: %s: %s\n", name, reason(text[name]))
			}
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
				res.good = append(res.good, e.Test)
			case e.Action == "skip":
				res.skipped = append(res.skipped, name)
			}
		}
	}
}

// reason is what a skipped test printed, without the lines of go test.
func reason(b *strings.Builder) string {
	if b == nil {
		return "no reason given"
	}
	var said []string
	for line := range strings.Lines(b.String()) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "=== ") && !strings.HasPrefix(line, "--- ") {
			said = append(said, line)
		}
	}
	return strings.Join(said, " ")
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
		if _, left := r.leftOut[name]; strings.HasSuffix(name, ".go") && !left {
			errs = append(errs, fmt.Errorf("in the list and not left out: %s", name))
		} else if !left && !slices.Contains(r.skipped, name) {
			errs = append(errs, fmt.Errorf("in the list and not skipped: %s", name))
		}
	}
	tests := 0
	for name, n := range r.leftOut {
		tests += n
		if _, ok := allowed[name]; !ok {
			errs = append(errs, fmt.Errorf("not built here and not in the list: %s (%d tests)", name, n))
		}
	}
	slices.SortStableFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	if r.passed == 0 {
		errs = append(errs, errors.New("no test passed"))
	}
	fmt.Fprintf(out, "%d tests passed, %d skipped, %d failures of tests and packages\n", r.passed, len(r.skipped), len(r.failed))
	fmt.Fprintf(out, "NOT RUN: %d tests in %d files that are built on Linux and not here\n", tests, len(r.leftOut))
	return errors.Join(errs...)
}

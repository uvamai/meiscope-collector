package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// The limits of "privacy lookup", the command that prints the hash a name takes
// in metadata-only mode. The list is read as a stream, so a long list costs no
// more memory than its longest line.
const (
	lookupMaxLines  = 1_000_000
	lookupMaxLine   = 4096 // bytes
	lookupMaxHashes = 1000
)

// lookupKey is one hostname key with the name it has in the credential file:
// the one in use, or the one kept before it.
type lookupKey struct {
	key   privacy.Key
	label string // "current" or "previous"
}

// lookupRow is one line of the answer: the hash, the name it came from, what
// was hashed and with which key.
type lookupRow struct {
	hash  string
	name  string
	kind  string // probe, adapter, path or store
	label string
}

// privacyLookup prints, for each name in the list, the hash that name takes in
// metadata-only mode. It reads only: it changes nothing, asks the core nothing,
// and needs no metadata-only mode to be set up, so it works also after
// "privacy disable". Nothing that was typed, no path and no key is in any
// error.
func privacyLookup(ctx context.Context, names string, hashes []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	if len(hashes) > lookupMaxHashes {
		return plain("at most 1000 hashes can be looked up at once")
	}
	want := map[string]bool{}
	for i, h := range hashes {
		if !privacy.IsHostHash(h) {
			return fmt.Errorf("argument %d is not a hash", i+1)
		}
		want[h] = true
	}
	keys, unreadable, err := lookupKeys(ctx, getenv)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		if unreadable {
			return plain("a credential file could not be read")
		}
		return plain("no hostname key was found here")
	}
	if unreadable {
		fmt.Fprintln(stderr, "a credential file could not be read")
	}
	in := io.Reader(stdin)
	var file *os.File
	if names != "-" {
		if file, err = os.Open(filepath.Clean(names)); err != nil {
			return plain("the file with the names cannot be read")
		}
		defer func() { _ = file.Close() }()
		in = file
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, lookupMaxLine), lookupMaxLine+1)
	out := bufio.NewWriter(stdout)
	defer func() { _ = out.Flush() }()
	found := map[string]bool{}
	var skipped, seen int
	var firstSkipped []string
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo > lookupMaxLines {
			return plain("the list has more than 1000000 lines")
		}
		if len(sc.Text()) > lookupMaxLine {
			return plain("a line in the list is longer than 4096 bytes")
		}
		rows, ok := lookupLineRows(sc.Text(), keys)
		if !ok {
			skipped++
			if len(firstSkipped) < 10 {
				firstSkipped = append(firstSkipped, strconv.Itoa(lineNo))
			}
			continue
		}
		seen++
		for _, row := range rows {
			if len(want) > 0 && !want[row.hash] {
				continue
			}
			found[row.hash] = true
			if _, err := fmt.Fprintf(out, "%s\t%s\t%s\t%s\n", row.hash, showLookupName(row.name), row.kind, row.label); err != nil {
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return plain("a line in the list is longer than 4096 bytes")
		}
		return plain("the list of names cannot be read")
	}
	if err := out.Flush(); err != nil {
		return err
	}
	if skipped > 0 {
		fmt.Fprintf(stderr, "%d names in the list are no host name and were skipped; first: lines %s\n", skipped, strings.Join(firstSkipped, ", "))
	}
	if len(want) > 0 {
		n := 0
		for h := range want {
			if found[h] {
				n++
			}
		}
		fmt.Fprintf(stderr, "%d of %d hashes found\n", n, len(want))
		if n < len(want) {
			return plain("not in this list, or hashed with a key that is not here")
		}
	}
	return nil
}

// lookupKeys copies the hostname keys, the one in use and the previous one,
// from every place a credential file can be, each key once. The lock under
// which they cannot change is given back before it returns, so a long list does
// not hold up the commands that change the setup. unreadable reports a
// credential file that is there but cannot be read: it is not "no key".
func lookupKeys(ctx context.Context, getenv func(string) string) (keys []lookupKey, unreadable bool, err error) {
	src, elsewhere, err := enrolledFiles(getenv)
	if err != nil {
		return nil, false, err
	}
	lock, err := lockToRead(ctx, stateDir(getenv))
	if err != nil {
		return nil, false, err
	}
	defer giveBack(lock)
	places := []credential.FileSource{src}
	if elsewhere {
		places = append(places, defaultFiles(getenv))
	}
	seen := map[string]bool{}
	for _, f := range places {
		p, err := placeOf(f)
		if err != nil && !errors.Is(err, credential.ErrVaultNames) {
			unreadable = true // a file that cannot be read contributes no key
			continue
		}
		for _, k := range []lookupKey{{p.key, "current"}, {p.previous, "previous"}} {
			if k.key.Valid() && !seen[k.key.ID()] {
				seen[k.key.ID()] = true
				keys = append(keys, k)
			}
		}
	}
	return keys, unreadable, nil
}

// lookupLineRows returns the hashes of one line of the list. A line is one host
// name, or a host followed by a tab and a path or a store name. ok is false for
// a line that is no name, which is skipped.
func lookupLineRows(line string, keys []lookupKey) (rows []lookupRow, ok bool) {
	host, value, hasValue := strings.Cut(line, "\t")
	if hasValue {
		kind, hash := "path", func(k privacy.Key, host, value string) (string, error) {
			return k.HashPath(host, value)
		}
		if !isLookupPath(value) {
			kind, hash = "store", func(k privacy.Key, host, value string) (string, error) {
				return k.MaskStore(host, value)
			}
		}
		for _, k := range keys {
			if h, err := hash(k.key, host, value); err == nil {
				rows = append(rows, lookupRow{hash: h, name: value, kind: kind, label: k.label})
			}
		}
		return rows, len(rows) > 0
	}
	for _, k := range keys {
		h, err := k.key.HashHost(host)
		if err != nil {
			continue
		}
		rows = append(rows, lookupRow{hash: h, name: host, kind: "probe", label: k.label})
		if a, err := k.key.HashAdapterHost(host); err == nil {
			rows = append(rows, lookupRow{hash: a, name: host, kind: "adapter", label: k.label})
		}
	}
	return rows, len(rows) > 0
}

// isLookupPath reports whether a value after a host is a file path rather than
// a store locator: a path starts with a separator, a store locator does not.
func isLookupPath(v string) bool {
	return strings.HasPrefix(v, "/") || strings.HasPrefix(v, `\`) || len(v) >= 2 && v[1] == ':'
}

// showLookupName quotes a name that holds a control character, so that a list
// from elsewhere cannot put a terminal escape into the answer.
func showLookupName(s string) string {
	if strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return strconv.Quote(s)
	}
	return s
}

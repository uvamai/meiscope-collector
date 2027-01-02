package main

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/scanstate"
)

// accountData names the files in the state directory dir that enrol --replace
// puts aside when the core enrols the server as another collector: what the old
// one took from its account (scan orders, scan-state numbers, search position,
// CT progress) or was still to send to it (a buffer). A setting that keeps one
// of them outside dir is refused before the code is used: it could not be put
// aside with the identity.
func accountData(getenv func(string) string, dir string) ([]string, error) {
	names := slices.Concat([]string{scopeVersionsFile, ctStateFile, searchFile, scanstate.FileName}, buffer.Files())
	for _, v := range []string{envScopeState, "MEISCOPE_CT_STATE_FILE", "MEISCOPE_BUFFER_DIR", "MEISCOPE_ADAPTER_STATE_FILE", "MEISCOPE_RECEIVER_DIR"} {
		p := strings.TrimSpace(getenv(v))
		if p == "" {
			continue
		}
		first, in := entryIn(dir, p)
		if !in {
			return nil, fmt.Errorf("%s keeps data of this collector outside the state directory %s, and enrol --replace puts aside only what is in it: remove the setting and move what it names into the state directory, or away. The enrolment code was not used", v, dir)
		}
		if first != "" && !slices.Contains(names, first) {
			names = append(names, first)
		}
	}
	return names, nil
}

// oldIdentity is what enrol --replace knows of the identity it replaces.
type oldIdentity struct {
	enrolled bool   // there is an identity.pem
	known    bool   // it could be loaded; id and core are its own
	id, core string //
	// localStop says that a person's stop (POST /pause) holds, or that
	// pause.json cannot be read, which is a stop too; pauseFile that the
	// file is there.
	localStop, pauseFile bool
}

// readOld reads the identity in dir, under the reservation. One that cannot
// be loaded counts as another collector's: its data is put aside.
func readOld(dir string) (oldIdentity, error) {
	var o oldIdentity
	var err error
	if o.enrolled, err = identity.Exists(dir); err != nil || !o.enrolled {
		return o, err
	}
	if s, err := identity.Load(dir); err == nil {
		o.known, o.id, o.core = true, s.CollectorID(), s.CoreURL()
	}
	_, err = os.Lstat(filepath.Join(dir, scanstate.FileName))
	o.pauseFile = err == nil
	o.localStop = o.pauseFile && scanstate.Open(dir, nil, nil).LocalPaused()
	return o, nil
}

// replaceIdentity saves cred in place of the old identity. Under the same
// collector id and core, the data of the collector stays; otherwise it is put
// aside too, and only a person's stop is kept.
func replaceIdentity(held *identity.Reservation, core string, key crypto.Signer, cred identity.Credentials, old oldIdentity, data []string, dir string, stdout, stderr io.Writer) (*identity.Store, error) {
	same := old.known && old.id == cred.CollectorID && sameURL(old.core, core)
	var aside []string
	var fresh map[string][]byte
	if !same {
		aside = data
		if old.localStop {
			fresh = map[string][]byte{scanstate.FileName: scanstate.LocalStop()}
		}
	}
	s, rep, err := held.Replace(core, key, cred, aside, fresh, time.Now())
	const next = "The code is used: ask your Meiscope admin for a re-register request for this collector and enrol with its code"
	if errors.Is(err, identity.ErrNotPutBack) {
		return nil, fmt.Errorf("the core issued a certificate, but it could not be kept: %w. %s", err, next)
	}
	if err != nil {
		return nil, fmt.Errorf("the core issued a certificate, but it could not be kept (%w). The old identity is back as it was. %s", err, next)
	}
	was := old.id
	if !old.known {
		was = "that could not be read"
	}
	fmt.Fprintf(stdout, "replaced the identity of collector %s: its private key is deleted; the other old files are kept in %s under names that begin with %s.\n", was, dir, rep.Aside)
	if !same {
		fmt.Fprintf(stdout, "the core enrolled this server as another collector, so the data of the old one was put aside too and none of it reaches the new one: %s. Delete the files that begin with %s when the old data is no longer needed (docs/install.md).\n", strings.Join(rep.Kept, ", "), rep.Aside)
		if old.localStop {
			fmt.Fprintln(stdout, "the local stop holds on: resume it (POST /resume) when the new collector may scan.")
		}
	}
	if rep.Leftover != nil {
		fmt.Fprintf(stderr, "warning: %v; the new identity is in place, and the next start of the collector or enrol ends this\n", rep.Leftover)
	}
	return s, nil
}

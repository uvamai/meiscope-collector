package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/uvamai/meiscope-collector/internal/clock"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/statedir/lockelsewhere"
)

const (
	newNames   = "--confirm-new-names"
	clearNames = "--confirm-clear-names"
)

// storedKeys is what a credential file has: the hostname key and the previous one.
// "" is no key. With none there is no file.
type storedKeys struct {
	key, previous string
	none          bool
}

var noFile = storedKeys{none: true}

// keep writes a credential file with k into dir, beside another credential.
func (k storedKeys) keep(t *testing.T, dir string) {
	t.Helper()
	src := filesIn(dir)
	if err := errors.Join(remove(src.Path), remove(src.IdentityPath)); err != nil {
		t.Fatal(err)
	}
	if !k.none {
		storeCredentials(t, dir, fmt.Sprintf(`{"api_token":"one","buffer_key":"two","hostname_key":%q,"hostname_key_previous":%q}`, k.key, k.previous))
	}
}

// keysIn is what the credential file in dir has. The other credentials must be
// there still.
func keysIn(t *testing.T, dir string) storedKeys {
	t.Helper()
	c, err := filesIn(dir).Contents()
	if errors.Is(err, credential.ErrNoFile) {
		return noFile
	}
	if err != nil {
		t.Fatal(err)
	}
	get := func(ref string) string { v, _ := c.Get(ref); return v.Reveal() }
	if get("api_token") != "one" || get(credential.RefBufferKey) != "two" {
		t.Errorf("%s: the other credentials are lost", dir)
	}
	return storedKeys{key: get(credential.RefHostnameKey), previous: get(credential.RefHostnameKeyPrevious)}
}

// twoPlaces is an enrolled state directory and another directory for credentials.
type twoPlaces struct{ dir, other string }

func newTwoPlaces(t *testing.T) twoPlaces {
	t.Helper()
	return twoPlaces{newEnrolledFixture(t, clock.System{}, 0).dir, t.TempDir()}
}

// settings are those of a service that has its credentials in the other
// directory, or else in the state directory.
func (p twoPlaces) settings(elsewhere bool, mode string) map[string]string {
	env := map[string]string{envStateDir: p.dir, envPrivacyMode: mode}
	if elsewhere {
		src := filesIn(p.other)
		env[envCredentialFile], env[envCredentialKey] = src.Path, src.IdentityPath
	}
	return env
}

// used is the directory of the file that the service uses.
func (p twoPlaces) used(elsewhere bool) string {
	if elsewhere {
		return p.other
	}
	return p.dir
}

// TestTheModeEndsOnlyWithDisable: whatever is there, host names are sent as they
// are only when there is no mark, no hostname key in either place, and no setting.
// Afterwards "privacy disable" has ended the mode, moved each key aside or deleted
// it, and changed nothing else.
func TestTheModeEndsOnlyWithDisable(t *testing.T) {
	p := newTwoPlaces(t)
	a, b, c := privacy.NewKey(), privacy.NewKey(), privacy.NewKey()
	pairs := map[string]storedKeys{
		"no file": noFile, "no key": {}, "the key": {key: a.Text()}, "both": {key: a.Text(), previous: b.Text()},
		"previous only": {previous: b.Text()}, "another": {key: c.Text()}, "damaged": {key: "x", previous: b.Text()},
		"rotation begun": {key: c.Text(), previous: a.Text()},
	}
	clearOnes := 0
	for _, mark := range []string{"", a.ID()} {
		for named, inNamed := range pairs {
			for state, inState := range pairs {
				for _, elsewhere := range []bool{false, true} {
					if !elsewhere && named != "no file" {
						continue // the service does not look there
					}
					for _, deleteKey := range []bool{false, true} {
						name := fmt.Sprintf("mark %q, named %s, state directory %s, delete %v", mark, named, state, deleteKey)
						setMark(t, p.dir, mark)
						inNamed.keep(t, p.other)
						inState.keep(t, p.dir)
						start := func(mode string) error {
							p, err := loadPrivacy(context.Background(), envOf(p.settings(elsewhere, mode)), true)
							if err == nil && p.Epoch() != privacy.ClearEpoch {
								return errors.New("in the mode")
							}
							return err
						}
						was := start("")
						if clean := mark == "" && inNamed.key == "" && inState.key == ""; (was == nil) != clean {
							t.Errorf("%s: before: %v", name, was)
						} else if clean {
							clearOnes++
						}
						before := contentsOf(t, p.dir)
						args := []string{"disable", clearNames}
						if deleteKey {
							args = append(args, "--delete-key")
						}
						out, told, err := privacyRunBoth(t, p.settings(elsewhere, ""), nil, args...)
						if mark != "" && !elsewhere && inState.key != a.Text() && inState.previous != a.Text() {
							// The key can be in the file of settings that this run does not see.
							if err == nil || !strings.Contains(err.Error(), "add --key-lost; nothing was changed") || !maps.Equal(before, contentsOf(t, p.dir)) {
								t.Errorf("%s: %v", name, err)
							}
							out, told, err = privacyRunBoth(t, p.settings(elsewhere, ""), nil, append(args, "--key-lost")...)
						}
						if err != nil {
							t.Errorf("%s: %v", name, err)
							continue
						}
						begun := mark != "" && (state == "rotation begun" || elsewhere && named == "rotation begun")
						if other := map[string]string{named: state, state: named}["rotation begun"]; !deleteKey && elsewhere && other == "another" {
							begun = false // the same key stays there
						}
						if want := "Removing the hostname key with the id " + c.ID() + "."; begun != (strings.Count(told, want) == 1) || begun != strings.Contains(told, "put back from an older") {
							t.Errorf("%s: the new key of the rotation: %s", name, told)
						}
						if err := start(""); err != nil {
							t.Errorf("%s: afterwards: %v", name, err)
						}
						if err := start(modeMetadataOnly); err == nil || !strings.Contains(err.Error(), "or remove the setting to send host names as they are") {
							t.Errorf("%s: with the setting: %v", name, err)
						}
						for dir, had := range map[string]storedKeys{p.other: inNamed, p.dir: inState} {
							want := had
							switch {
							case had.none:
							case deleteKey:
								want = storedKeys{}
							case had.key == "x":
								want.key = ""
							case had.previous == a.Text() && mark != "": // the new key was never used
								want = storedKeys{previous: a.Text()}
							case had.key != "":
								want = storedKeys{previous: had.key}
							}
							if got := keysIn(t, dir); got != want {
								t.Errorf("%s: %s: not the keys that were to stay", name, dir)
							}
						}
						after := contentsOf(t, p.dir)
						if !strings.HasPrefix(before["identity.pem"], after["identity.pem"]) || strings.Contains(after["identity.pem"], "MEISCOPE") || !strings.HasSuffix(after["identity.pem"], "-----END CERTIFICATE-----\n") {
							t.Errorf("%s: more than the mark was taken away", name)
						}
						for _, m := range []map[string]string{before, after} {
							delete(m, "identity.pem")
							delete(m, credential.DefaultFile)
						}
						if !maps.Equal(before, after) {
							t.Errorf("%s: another file was changed", name)
						}
						nothing := was == nil && (!deleteKey || inNamed.previous == "" && inState.previous == "")
						if strings.Contains(out, "is not set up here; nothing was changed") != nothing {
							t.Errorf("%s: %s", name, out)
						}
						// The text says what was done here, and nothing else.
						hadKey := usable(inNamed.key) || usable(inState.key)
						hadEarlier := inNamed.previous != "" || inState.previous != ""
						for said, right := range map[string]bool{
							"No hostname key was found here":               !nothing && !hadKey && !hadEarlier,
							"was deleted, the previous one too":            !nothing && deleteKey && (hadKey || hadEarlier),
							"An earlier one stays":                         !nothing && !deleteKey && !hadKey && hadEarlier,
							"The hostname key stays":                       !nothing && !deleteKey && hadKey,
							"run the command again with the same settings": !elsewhere,
							"Results that waited on this host are ":        !nothing,
						} {
							if strings.Contains(out, said) != right {
								t.Errorf("%s: %q: %s", name, said, out)
							}
						}
						gone := false // a key that names were sent with is in neither place now
						for _, had := range []storedKeys{inNamed, inState} {
							for _, k := range []string{had.key, had.previous} {
								if had.key == c.Text() && had.previous == a.Text() && mark != "" && k == had.key {
									continue
								}
								left := []storedKeys{keysIn(t, p.other), keysIn(t, p.dir)}
								gone = gone || usable(k) && left[0].previous != k && left[1].previous != k
							}
						}
						if !deleteKey && strings.Contains(out, "an older hostname key was removed") != gone {
							t.Errorf("%s: a key is gone: %v: %s", name, gone, out)
						}
						for _, k := range []privacy.Key{a, b, c} { // a removed key is named, and only a removed one
							left := []storedKeys{keysIn(t, p.other), keysIn(t, p.dir)}
							stays := slices.ContainsFunc(left, func(s storedKeys) bool { return s.previous == k.Text() })
							if named := strings.Contains(out, k.ID()); named && (stays || deleteKey) || named != strings.Contains(out, "(id "+k.ID()+")") {
								t.Errorf("%s: %s: %s", name, k.ID(), out)
							}
						}
						if gone && !deleteKey && !strings.Contains(out, "an older hostname key was removed (id ") {
							t.Errorf("%s: the removed key is not named: %s", name, out)
						}
						if !nothing && (!strings.Contains(out, "Remove the line MEISCOPE_PRIVACY_MODE=metadata_only") || !strings.Contains(out, "host names are sent as they are")) {
							t.Errorf("%s: %s", name, out)
						}
					}
				}
			}
		}
	}
	if clearOnes == 0 {
		t.Error("no case in which host names were sent before, so the others show nothing")
	}
}

func usable(key string) bool { return key != "" && key != "x" }

// TestPrivacyRotateWhichKey goes through what can be there and what can be given.
// A refusal changes nothing.
func TestPrivacyRotateWhichKey(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	a, b, c, d := privacy.NewKey(), privacy.NewKey(), privacy.NewKey(), privacy.NewKey()
	A, B, C, D := a.Text(), b.Text(), c.Text(), d.Text()
	const made, notHere = "new", "that this collector was set up with is not here"
	type row struct {
		mark           string
		named, inState storedKeys // the service uses named, unless there is no such setting
		elsewhere      bool
		given          string
		lost           bool
		key, previous  string     // afterwards, in the file that the service uses
		inStateAfter   storedKeys // with elsewhere
		err            string
	}
	rows := map[string]row{
		"the key":                              {mark: a.ID(), inState: storedKeys{key: A}, key: made, previous: A},
		"the key and an older one":             {mark: a.ID(), inState: storedKeys{key: A, previous: B}, key: made, previous: A},
		"given":                                {mark: a.ID(), inState: storedKeys{key: A}, given: B, key: B, previous: A},
		"given: the present one":               {mark: a.ID(), inState: storedKeys{key: A}, given: A, err: "a rotation needs another one"},
		"given: the lost one":                  {mark: a.ID(), inState: storedKeys{}, given: A, lost: true, err: "use privacy init --key-file -"},
		"begun":                                {mark: a.ID(), inState: storedKeys{key: B, previous: A}, key: B, previous: A},
		"begun, given another":                 {mark: a.ID(), inState: storedKeys{key: B, previous: A}, given: C, key: C, previous: A},
		"begun, said to be lost":               {mark: a.ID(), inState: storedKeys{key: B, previous: A}, lost: true, err: "is not lost"},
		"not lost":                             {mark: a.ID(), inState: storedKeys{key: A}, lost: true, err: "is not lost"},
		"no file":                              {mark: a.ID(), inState: noFile, err: notHere},
		"no file, lost":                        {mark: a.ID(), inState: noFile, lost: true, key: made},
		"no file, lost, given":                 {mark: a.ID(), inState: noFile, lost: true, given: B, key: B},
		"no key in the file":                   {mark: a.ID(), inState: storedKeys{previous: B}, err: notHere},
		"no key in the file, lost":             {mark: a.ID(), inState: storedKeys{previous: B}, lost: true, key: made, previous: B},
		"another one":                          {mark: a.ID(), inState: storedKeys{key: B}, err: notHere},
		"another one, given":                   {mark: a.ID(), inState: storedKeys{key: B}, given: C, err: notHere},
		"another one, lost":                    {mark: a.ID(), inState: storedKeys{key: B}, lost: true, key: made, previous: B},
		"another one with another one, lost":   {mark: a.ID(), inState: storedKeys{key: B, previous: C}, lost: true, key: made, previous: B},
		"damaged":                              {mark: a.ID(), inState: storedKeys{key: "x", previous: B}, err: notHere},
		"damaged, lost":                        {mark: a.ID(), inState: storedKeys{key: "x", previous: B}, lost: true, key: made, previous: B},
		"no mark, the key":                     {inState: storedKeys{key: A}, err: "run privacy init, or privacy disable"},
		"no mark, the key, lost":               {inState: storedKeys{key: A}, lost: true, err: "run privacy init, or privacy disable"},
		"no mark, no key":                      {inState: storedKeys{}, lost: true, err: "run privacy init, or privacy disable"},
		"damaged mark":                         {mark: "x", inState: storedKeys{key: A}, err: "enrol this collector again"},
		"named":                                {mark: a.ID(), elsewhere: true, named: storedKeys{key: A}, inState: noFile, key: made, previous: A, inStateAfter: noFile},
		"named, and the same in both":          {mark: a.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: A}, key: made, previous: A, inStateAfter: storedKeys{previous: A}},
		"named, and an old one":                {mark: a.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: B, previous: C}, key: made, previous: A, inStateAfter: storedKeys{previous: B}},
		"named, and a damaged one":             {mark: a.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: "x", previous: C}, key: made, previous: A, inStateAfter: storedKeys{previous: C}},
		"named, and only a previous one":       {mark: a.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{previous: C}, key: made, previous: A, inStateAfter: storedKeys{previous: C}},
		"the key waits in the state":           {mark: a.ID(), elsewhere: true, named: noFile, inState: storedKeys{key: A}, key: made, previous: A, inStateAfter: storedKeys{previous: A}},
		"the key waits, another is named":      {mark: a.ID(), elsewhere: true, named: storedKeys{key: B}, inState: storedKeys{key: A}, key: A, previous: B, inStateAfter: storedKeys{key: A}},
		"begun in the state directory":         {mark: a.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: B, previous: A}, key: B, previous: A, inStateAfter: storedKeys{key: B, previous: A}},
		"begun in the named file":              {mark: a.ID(), elsewhere: true, named: storedKeys{key: B, previous: A}, inState: storedKeys{key: A}, key: B, previous: A, inStateAfter: storedKeys{previous: A}},
		"given, and it waits in the state":     {mark: a.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: D}, given: D, key: D, previous: A, inStateAfter: storedKeys{key: D}},
		"begun, given the replaced one":        {mark: a.ID(), inState: storedKeys{key: B, previous: A}, given: A, err: "a rotation needs another one"},
		"given: the one before":                {mark: a.ID(), inState: storedKeys{key: A, previous: B}, given: B, err: "was replaced and may be known to others"},
		"given: the one before, elsewhere":     {mark: a.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{previous: B}, given: B, err: "was replaced and may be known to others"},
		"done where the service does not look": {mark: b.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: B, previous: A}, key: B, previous: A, inStateAfter: storedKeys{key: B, previous: A}},
		"the same, no key named":               {mark: b.ID(), elsewhere: true, named: noFile, inState: storedKeys{key: B, previous: A}, key: B, previous: A, inStateAfter: storedKeys{key: B, previous: A}},
		"the same, a damaged key named":        {mark: b.ID(), elsewhere: true, named: storedKeys{key: "x"}, inState: storedKeys{key: B, previous: A}, key: B, previous: A, inStateAfter: storedKeys{key: B, previous: A}},
		"the same, given it":                   {mark: b.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: B, previous: A}, given: B, key: B, previous: A, inStateAfter: storedKeys{key: B, previous: A}},
		"the same, given another":              {mark: b.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: B, previous: A}, given: C, err: "does not have the present hostname key yet"},
		"the same, said to be lost":            {mark: b.ID(), elsewhere: true, named: storedKeys{key: A}, inState: storedKeys{key: B, previous: A}, lost: true, err: "is not lost"},
		"done elsewhere, a third one named":    {mark: b.ID(), elsewhere: true, named: storedKeys{key: C}, inState: storedKeys{key: B, previous: A}, key: B, previous: C, inStateAfter: storedKeys{key: B, previous: A}},
		"in neither place":                     {mark: a.ID(), elsewhere: true, named: storedKeys{key: B}, inState: storedKeys{key: C}, err: notHere},
		"in neither place, lost":               {mark: a.ID(), elsewhere: true, named: storedKeys{key: B}, inState: storedKeys{key: C}, lost: true, key: made, previous: B, inStateAfter: storedKeys{previous: C}},
		"named file lost after a rotation":     {mark: b.ID(), elsewhere: true, named: noFile, inState: storedKeys{previous: A}, lost: true, key: made, inStateAfter: storedKeys{previous: A}},
		"in neither place, lost, none in one":  {mark: a.ID(), elsewhere: true, named: noFile, inState: noFile, lost: true, key: made, inStateAfter: noFile},
	}
	for name, r := range rows {
		setMark(t, p.dir, r.mark)
		r.inState.keep(t, p.dir)
		noFile.keep(t, p.other)
		if r.elsewhere {
			r.named.keep(t, p.other)
		}
		before, beforeOther := contentsOf(t, p.dir), contentsOf(t, p.other)
		args := []string{"rotate", newNames}
		var in io.Reader
		if r.lost {
			args = append(args, "--key-lost")
		}
		if r.given != "" {
			args, in = append(args, "--key-file", "-"), strings.NewReader(r.given+"\n")
		}
		out, err := privacyRun(t, p.settings(r.elsewhere, ""), in, args...)
		if r.err != "" {
			if err == nil || !strings.Contains(err.Error(), r.err) || !strings.Contains(err.Error(), "nothing was changed") || out != "" {
				t.Errorf("%s: %v", name, err)
			}
			if !maps.Equal(before, contentsOf(t, p.dir)) || !maps.Equal(beforeOther, contentsOf(t, p.other)) {
				t.Errorf("%s: a file was changed", name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		c, err := filesIn(p.used(r.elsewhere)).Contents()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		k, _ := c.Get(credential.RefHostnameKey)
		previous, _ := c.Get(credential.RefHostnameKeyPrevious)
		if r.key == made {
			for _, old := range []string{"", A, B, C, D} {
				if k.Reveal() == old {
					t.Errorf("%s: the key is not a new one", name)
				}
			}
		} else if k.Reveal() != r.key {
			t.Errorf("%s: another key", name)
		}
		if previous.Reveal() != r.previous {
			t.Errorf("%s: another previous key", name)
		}
		if r.elsewhere {
			if got := keysIn(t, p.dir); got != r.inStateAfter {
				t.Errorf("%s: not the keys that were to stay in the state directory", name)
			}
		}
		mode, err := modeToCollect(context.Background(), envOf(p.settings(r.elsewhere, modeMetadataOnly)), true)
		if err != nil || mode.KeyID() != keyOf(k).ID() || !strings.Contains(out, "Key id: "+mode.KeyID()+" ") {
			t.Errorf("%s: the service: %q, %v; %s", name, mode.KeyID(), err, out)
		}
		// The text says what was done here, and nothing else.
		had := []storedKeys{r.inState}
		if r.elsewhere {
			had = append(had, r.named)
		}
		stays, earlier := false, r.previous != "" // the key of before, or only one from before that
		// Only the place that the service does not use has one.
		there := r.elsewhere && r.previous == "" && r.inStateAfter.previous != ""
		// The key was in the state directory and perhaps never in use, or always.
		copied := r.elsewhere && r.key == r.inState.key && r.mark == keyOf(credential.NewSecret(r.key)).ID() && (r.named.key == "" || r.named.key != r.inState.previous)
		unused := r.given != "" && r.given != B && r.inState == storedKeys{key: B, previous: A} && r.mark == a.ID()
		gone := false
		for _, h := range had {
			stays = stays || r.previous != "" && (h.key == r.previous || r.key != made && r.given == "" && h.previous == r.previous)
			for _, k := range []string{h.key, h.previous} {
				kept := k == r.key || k == r.previous || r.elsewhere && (k == r.inStateAfter.key || k == r.inStateAfter.previous)
				if usable(k) && !kept && (!unused || k != B) {
					gone = true
					if !strings.Contains(out, "(id "+keyOf(credential.NewSecret(k)).ID()+")") {
						t.Errorf("%s: the removed key is not named: %s", name, out)
					}
				}
			}
		}
		if strings.HasPrefix(name, "begun, given") { // the one that was begun was never used
			stays = true
		}
		for said, right := range map[string]bool{
			"the files named by":                                                     r.elsewhere,
			"run the command again with the same settings":                           !r.elsewhere,
			"The key that was here before stays":                                     stays,
			"The lost key was not found here":                                        !stays && (earlier || there),
			"No earlier key was found here":                                          !stays && !earlier && !there,
			"An earlier key stays\nin credentials.age in the state directory as":     there,
			"The hostname key with the id " + b.ID() + " was removed.":               unused,
			"The key was here already":                                               copied,
			"run this command\nagain":                                                copied,
			"an older hostname key was removed":                                      gone,
			"The key was stored by an earlier run":                                   !copied && r.key != made && (r.given == "" || name == "the same, given it"),
			"Every host gets a new name. ":                                           !copied,
			"If the service used another key until now, every host gets a new name.": copied,
			"every other collector that had the":                                     true,
			"Results that waited on this host are":                                   true,
			"Back up the key":                                                        true,
		} {
			if strings.Contains(out, said) != right {
				t.Errorf("%s: %q: %s", name, said, out)
			}
		}
	}
}

// TestPrivacyInitWithAKeyInEachPlace: the key of the file that the service uses
// counts, then the one that is given, then the one that waits in the state
// directory, and none that does not fit the mark.
func TestPrivacyInitWithAKeyInEachPlace(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	a, b, c := privacy.NewKey(), privacy.NewKey(), privacy.NewKey()
	for name, x := range map[string]struct {
		mark                  string
		named, inState, given privacy.Key
		inStatePrevious       privacy.Key
		want, err             string
	}{
		"both, no mark":                         {named: a, inState: b, want: a.ID()},
		"two keys, mark fits the named one":     {mark: a.ID(), named: a, inState: b, want: a.ID()},
		"two keys, mark fits neither":           {mark: c.ID(), named: a, inState: b, err: "not the hostname key that this collector was set up with"},
		"waiting, another given":                {inState: b, given: c, want: c.ID()},
		"mark of the waiting one":               {mark: b.ID(), inState: b, want: b.ID()},
		"mark of the waiting, other named":      {mark: b.ID(), named: a, inState: b, err: "run privacy rotate again to finish it"},
		"rotation begun in the state directory": {mark: a.ID(), named: a, inState: b, inStatePrevious: a, err: "run privacy rotate again to finish it"},
		"mark, another waits":                   {mark: a.ID(), inState: b, err: "privacy rotate --key-lost"},
		"mark, another waits, right given":      {mark: a.ID(), inState: b, given: a, want: a.ID()},
	} {
		text := func(k privacy.Key) storedKeys {
			if !k.Valid() {
				return noFile
			}
			return storedKeys{key: k.Text()}
		}
		setMark(t, p.dir, x.mark)
		text(x.named).keep(t, p.other)
		inState := text(x.inState)
		if x.inStatePrevious.Valid() {
			inState.previous = x.inStatePrevious.Text()
		}
		inState.keep(t, p.dir)
		var in io.Reader
		var args []string
		if x.given.Valid() {
			in, args = strings.NewReader(x.given.Text()), []string{"--key-file", "-"}
		}
		_, err := setUp(t, p.settings(true, ""), in, args...)
		if keysIn(t, p.dir) != inState {
			t.Errorf("%s: the state directory was changed", name)
		}
		if x.err != "" {
			if err == nil || !strings.Contains(err.Error(), x.err) || markIn(t, p.dir) != x.mark || keysIn(t, p.other) != text(x.named) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		named := storedKey(t, p.other)
		c, cerr := filesIn(p.other).Contents()
		previous, _ := c.Get(credential.RefHostnameKeyPrevious)
		if cerr != nil || !named.Valid() || named.ID() != x.want || !previous.Empty() {
			t.Errorf("%s: the named file holds key %s and previous %s, %v; want only the key %s", name, named.ID(), previous.Reveal(), cerr, x.want)
		}
		mode, merr := modeToCollect(context.Background(), envOf(p.settings(true, modeMetadataOnly)), true)
		if err != nil || merr != nil || mode.KeyID() != x.want || markIn(t, p.dir) != x.want {
			t.Errorf("%s: %v, %v, %s", name, err, merr, mode.KeyID())
		}
	}
}

// TestOneFileByTwoPaths: settings name the credential file in the state directory
// through a link, or on Windows, where a link is refused, in capital letters. The
// new key is not taken for an old one of another place.
func TestOneFileByTwoPaths(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	storedKeys{key: key.Text()}.keep(t, p.dir)
	link := filepath.Join(t.TempDir(), "link")
	if runtime.GOOS == "windows" {
		link = strings.ToUpper(p.dir)
	} else if err := os.Symlink(p.dir, link); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{p.dir, link} {
		was := keysIn(t, p.dir).key
		src := filesIn(dir)
		env := map[string]string{envStateDir: p.dir, envCredentialFile: src.Path, envCredentialKey: src.IdentityPath}
		if _, err := privacyRun(t, env, nil, "rotate", newNames); err != nil {
			t.Fatal(err)
		}
		now := keysIn(t, p.dir)
		if now.key == "" || now.key == was || now.previous != was || storedKey(t, p.dir).ID() != markIn(t, p.dir) {
			t.Errorf("%s: not one rotation", dir)
		}
	}
	src := filesIn(link)
	if _, err := privacyRun(t, map[string]string{envStateDir: p.dir, envCredentialFile: src.Path, envCredentialKey: src.IdentityPath}, nil, "disable", clearNames); err != nil {
		t.Fatal(err)
	}
	if now := keysIn(t, p.dir); now.key != "" || now.previous == "" {
		t.Error("disable: the key was not kept as the previous one")
	}
	// The file is looked at twice, and taken back once.
	old, begun := privacy.NewKey(), privacy.NewKey()
	setMark(t, p.dir, old.ID())
	storedKeys{key: begun.Text(), previous: old.Text()}.keep(t, p.dir)
	_, told, err := privacyRunBoth(t, map[string]string{envStateDir: p.dir, envCredentialFile: src.Path, envCredentialKey: src.IdentityPath}, nil, "disable", clearNames)
	if got := keysIn(t, p.dir); err != nil || got != (storedKeys{previous: old.Text()}) || strings.Count(told, begun.ID()) != 1 {
		t.Errorf("disable in a begun rotation: the old key is not the previous one, or the text is wrong: %v, %s", err, told)
	}
}

// killed is one moment in which a command is killed: it waits for a lock that
// another process holds, and reached says that everything before that was done.
type killed struct {
	name      string
	elsewhere bool
	args      []string
	lockIn    func(twoPlaces) string
	lock      string
	reached   func(t *testing.T, p twoPlaces, was privacy.Key) bool
	want      string // what the service says then
}

func theState(p twoPlaces) string { return p.dir }
func theOther(p twoPlaces) string { return p.other }

// keyNow is the hostname key in dir while another process may write it.
func keyNow(dir string) (key, previous privacy.Key) {
	c, _ := filesIn(dir).Contents()
	k, _ := c.Get(credential.RefHostnameKey)
	p, _ := c.Get(credential.RefHostnameKeyPrevious)
	return keyOf(k), keyOf(p)
}

// TestTheCommandIsKilled: "privacy rotate" and "privacy disable" are killed between
// any two of their steps. Nothing is collected from then on, with any setting, and
// the same command finishes the change, with the same new key.
func TestTheCommandIsKilled(t *testing.T) {
	const rotating, ending = "the change of the hostname key was begun and not finished", "begun and not finished"
	rotate, disable := []string{"rotate", newNames}, []string{"disable", clearNames}
	noMark := func(t *testing.T, p twoPlaces, _ privacy.Key) bool { t.Helper(); return markIn(t, p.dir) == "" }
	changed := func(dir func(twoPlaces) string) func(*testing.T, twoPlaces, privacy.Key) bool {
		return func(_ *testing.T, p twoPlaces, was privacy.Key) bool {
			key, previous := keyNow(dir(p))
			return key.ID() != was.ID() && previous.ID() == was.ID()
		}
	}
	for _, k := range []killed{
		{"rotate, before the mark", false, rotate, theState, statedir.IdentityLock, changed(theState), rotating},
		{"rotate, before the other place", true, rotate, theState, statedir.CredentialsLock, changed(theOther), rotating},
		{"rotate, two places, before the mark", true, rotate, theState, statedir.IdentityLock, changed(theState), rotating},
		{"disable, before the key", false, disable, theState, statedir.CredentialsLock, noMark, ending},
		{"disable, two places, before the keys", true, disable, theOther, statedir.CredentialsLock, noMark, ending},
		{"disable, before the other place", true, disable, theState, statedir.CredentialsLock, changed(theOther), ending},
	} {
		t.Run(k.name, func(t *testing.T) {
			p := newTwoPlaces(t)
			was, _ := setUpMode(t, p.dir)
			storedKeys{key: was.Text()}.keep(t, p.dir)
			if k.elsewhere {
				storedKeys{key: was.Text()}.keep(t, p.other)
			}
			release := lockelsewhere.Hold(t, k.lockIn(p), k.lock, statedir.Exclusive)
			cmd, out := runElsewhere(t, p.dir, p.settings(k.elsewhere, ""), k.args...)
			eventually(t, "the command waits for the next step", func() bool { return k.reached(t, p, was) })
			if lockelsewhere.Free(t, p.dir, statedir.PrivacyLock) {
				t.Errorf("something can collect meanwhile: %s", out.String())
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			release()
			begun, _ := keyNow(p.used(k.elsewhere))
			for _, offered := range []bool{false, true} {
				metadataOnlyOffered = offered
				for _, setting := range []string{"", modeFull, modeMetadataOnly} {
					env := p.settings(k.elsewhere, setting)
					want := k.want
					switch {
					case want == rotating && setting != modeMetadataOnly:
						want = "is missing in its settings"
					case want == ending && setting == modeMetadataOnly:
						want = "not set up for metadata-only mode"
					}
					for name, collect := range collectingWith(t, env, func() { t.Error("a command works") }) {
						if err := collect(context.Background()); err == nil || !strings.Contains(err.Error(), want) {
							t.Errorf("%s with %q, offered %v: %v", name, setting, offered, err)
						}
					}
					if m := modeBeforeCollecting(envOf(env)); m.Valid() {
						t.Errorf("the log shows names with %q", setting)
					}
				}
			}
			offerMode(t)
			if _, err := privacyRun(t, p.settings(k.elsewhere, ""), nil, k.args...); err != nil {
				t.Fatal(err)
			}
			setting, wantKey := "", ""
			if k.want == rotating {
				setting, wantKey = modeMetadataOnly, begun.ID()
			}
			mode, err := modeToCollect(context.Background(), envOf(p.settings(k.elsewhere, setting)), true)
			if err != nil || mode.KeyID() != wantKey {
				t.Errorf("after the second time: %q, want %q, %v", mode.KeyID(), wantKey, err)
			}
			for _, dir := range []string{p.dir, p.used(k.elsewhere)} {
				if key, previous := keyNow(dir); previous.ID() != was.ID() || key.Valid() != (wantKey != "" && dir == p.used(k.elsewhere)) {
					t.Errorf("%s: keys %q and %q", dir, key.ID(), previous.ID())
				}
			}
		})
	}
}

// TestInitAfterAnInterruptedDisable: the way back to the mode, with the same key.
func TestInitAfterAnInterruptedDisable(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	if err := identity.RemoveMark(p.dir, key.ID()); err != nil {
		t.Fatal(err)
	}
	if err := keyWithoutMark(envOf(p.settings(false, ""))); err == nil || !strings.Contains(err.Error(), "privacy init") || !strings.Contains(err.Error(), "privacy disable") {
		t.Errorf("the text names both ways: %v", err)
	}
	if _, err := setUp(t, p.settings(false, ""), nil); err != nil || markIn(t, p.dir) != key.ID() {
		t.Errorf("%v", err)
	}
}

// TestAPowerLossTakesAnyStepBack: some systems can lose the last replacements of
// files in any mixture. After disable each of them but the last state stops the
// collector, and after rotate none makes it send host names as they are. In each
// the command gets it going again.
func TestAPowerLossTakesAnyStepBack(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	for _, command := range []string{"disable", "rotate"} {
		was, _ := setUpMode(t, p.dir)
		storedKeys{key: was.Text()}.keep(t, p.dir)
		storedKeys{key: was.Text()}.keep(t, p.other)
		files := []string{filepath.Join(p.dir, "identity.pem"), filesIn(p.dir).Path, filesIn(p.other).Path}
		read := func() (all []string) {
			for _, f := range files {
				b, err := os.ReadFile(f) //nolint:gosec // a file of the test
				if err != nil {
					t.Fatal(err)
				}
				all = append(all, string(b))
			}
			return all
		}
		confirm := map[string]string{"disable": clearNames, "rotate": newNames}[command]
		before := read()
		if _, err := privacyRun(t, p.settings(true, ""), nil, command, confirm); err != nil {
			t.Fatal(err)
		}
		after := read()
		all := 1<<len(files) - 1
		for done := range all + 1 { // each bit is a file that is new
			for i, f := range files {
				content := before[i]
				if done&(1<<i) != 0 {
					content = after[i]
				}
				if err := os.WriteFile(f, []byte(content), 0o600); err != nil { //nolint:gosec // a file of the test
					t.Fatal(err)
				}
			}
			if _, err := loadPrivacy(context.Background(), envOf(p.settings(true, "")), true); (err == nil) != (command == "disable" && done == all) {
				t.Errorf("%s, %03b: host names are sent as they are, or not at the end: %v", command, done, err)
			}
			_, err := privacyRun(t, p.settings(true, ""), nil, command, confirm)
			if command == "rotate" && err != nil { // the new key is lost, and the old one does not fit the mark
				if !strings.Contains(err.Error(), "is not here") {
					t.Errorf("%s, %03b: %v", command, done, err)
				}
				_, err = privacyRun(t, p.settings(true, ""), nil, command, confirm, "--key-lost")
			}
			if err != nil {
				t.Errorf("%s, %03b: %v", command, done, err)
			}
			mode := map[string]string{"disable": "", "rotate": modeMetadataOnly}[command]
			if _, err := modeToCollect(context.Background(), envOf(p.settings(true, mode)), true); err != nil {
				t.Errorf("%s, %03b: afterwards: %v", command, done, err)
			}
			_, previous := keyNow(p.other)
			_, inState := keyNow(p.dir)
			if previous.ID() != was.ID() && inState.ID() != was.ID() {
				t.Errorf("%s, %03b: the old key is lost", command, done)
			}
		}
	}
}

// TestPrivacyChangeRefuses: rotate is not offered and disable is; both ask for
// their confirmation, take nothing else, and never repeat what was typed.
func TestPrivacyChangeRefuses(t *testing.T) {
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	env := p.settings(false, "")
	before := listing(t, p.dir)
	refused := func(in io.Reader, want string, args ...string) {
		t.Helper()
		if _, err := privacyRun(t, env, in, args...); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "nothing was changed") {
			t.Errorf("%d arguments: %v, want %q", len(args), err, want)
		}
		if after := listing(t, p.dir); after != before {
			t.Errorf("%d arguments: files were changed:\n%s\n%s", len(args), before, after)
			before = after
		}
	}
	refused(nil, "not available in this version", "rotate")
	refused(nil, "not available in this version", "rotate", newNames, "--key-file", "-")
	refused(nil, "Add --confirm-clear-names", "disable")
	refused(nil, "nobody can look up the old names any more without a backup of the key. Add --confirm-clear-names", "disable", "--delete-key")
	offerMode(t)
	typed := privacy.NewKey().Text()
	refused(nil, "Add --confirm-new-names", "rotate")
	refused(nil, "Add --confirm-new-names", "rotate", "--key-file", "-", "--key-lost")
	for _, args := range [][]string{
		{"rotate", newNames, typed},
		{"rotate", newNames, "--" + typed},
		{"rotate", newNames, "--key-lost=" + typed},
		{"rotate", newNames, "--key-file", typed},
		{"rotate", newNames, "--key-file="},
		{"rotate", clearNames},
		{"rotate", newNames, "--delete-key"},
		{"disable", clearNames, typed},
		{"disable", newNames},
		{"disable", clearNames, "--key-file", "-"},
		{"init", newNames},
	} {
		refused(nil, "nothing was changed", args...)
	}
	refused(strings.NewReader("zz-marker\n"), "not a hostname key", "rotate", newNames, "--key-file", "-")
	refused(strings.NewReader(weakKeyText), "not usable", "rotate", newNames, "--key-file", "-")
	if err := privacyCmd(context.Background(), []string{typed}, mustNotRead{t}, io.Discard, io.Discard, envOf(env)); err == nil || strings.Contains(err.Error(), typed[:12]) {
		t.Errorf("%v", err)
	}
	if markIn(t, p.dir) != key.ID() || storedKey(t, p.dir).ID() != key.ID() {
		t.Error("the mode was changed")
	}
	empty := t.TempDir()
	for _, args := range [][]string{{"rotate", newNames}, {"disable", clearNames}} {
		if _, err := privacyRun(t, map[string]string{envStateDir: empty}, nil, args...); err == nil || !strings.Contains(err.Error(), "run enrol first") {
			t.Errorf("not enrolled: %v", err)
		}
		one := maps.Clone(env)
		one[envCredentialFile] = "zz-marker"
		if _, err := privacyRun(t, one, nil, args...); err == nil || !strings.Contains(err.Error(), "or neither") {
			t.Errorf("one setting: %v", err)
		}
	}
	if left := listing(t, empty); left != "" {
		t.Errorf("a file was made: %s", left)
	}
}

// TestPrivacyChangeStopsBeforeItBegins: beside the service, with a mark or an
// identity that is damaged, and with a credential file that cannot be read in
// either place, nothing is changed. The cause can name a file, the text does not.
func TestPrivacyChangeStopsBeforeItBegins(t *testing.T) {
	offerMode(t)
	was := setupWait
	setupWait = 100 * time.Millisecond
	t.Cleanup(func() { setupWait = was })
	commands := [][]string{{"rotate", newNames}, {"rotate", newNames, "--key-lost"}, {"disable", clearNames}, {"disable", clearNames, "--delete-key"}}
	for name, c := range map[string]struct {
		spoil    func(t *testing.T, p twoPlaces) (undo func())
		want     string
		hasCause bool
	}{
		"the service runs": {func(t *testing.T, p twoPlaces) func() {
			t.Helper()
			return lockelsewhere.Hold(t, p.dir, statedir.PrivacyLock, statedir.Shared)
		}, "stop the service first", false},
		"a damaged mark": {func(t *testing.T, p twoPlaces) func() {
			t.Helper()
			setMark(t, p.dir, "x")
			return func() {}
		}, "put the files of the identity back from your backup, or enrol this collector again; nothing was changed: the mark of metadata-only mode", false},
		"a damaged identity": {func(t *testing.T, p twoPlaces) func() {
			t.Helper()
			if err := os.WriteFile(filepath.Join(p.dir, "ca.pem"), []byte("zz-marker"), 0o600); err != nil {
				t.Fatal(err)
			}
			return func() {}
		}, "the identity in the state directory cannot be used", false},
		"the named file": {func(t *testing.T, p twoPlaces) func() {
			t.Helper()
			storeCredentials(t, p.other, `["zz-marker"]`)
			return func() {}
		}, "does not hold a reference map", true},
		"a directory in its place": {func(t *testing.T, p twoPlaces) func() {
			t.Helper()
			file := filesIn(p.other).Path
			if err := errors.Join(os.Remove(file), os.MkdirAll(filepath.Join(file, "zz-marker"), 0o700)); err != nil {
				t.Fatal(err)
			}
			return func() { _ = os.RemoveAll(file) }
		}, "credential file", true},
		"the file in the state directory": {func(t *testing.T, p twoPlaces) func() {
			t.Helper()
			storeCredentials(t, p.dir, `["zz-marker"]`)
			return func() {}
		}, "does not hold a reference map", true},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTwoPlaces(t)
			key, _ := setUpMode(t, p.dir)
			storedKeys{key: key.Text()}.keep(t, p.dir)
			storedKeys{key: key.Text()}.keep(t, p.other)
			undo := c.spoil(t, p)
			defer undo()
			before, beforeOther := contentsOf(t, p.dir), contentsOf(t, p.other)
			for _, args := range commands {
				_, err := privacyRun(t, p.settings(true, ""), nil, args...)
				if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "nothing was changed") {
					t.Errorf("%q: %v", args, err)
				}
				if all := causes(err); c.hasCause && !strings.Contains(all, p.dir) && !strings.Contains(all, p.other) {
					t.Errorf("%q: no cause names a file, so this shows nothing", args)
				}
				if !maps.Equal(before, contentsOf(t, p.dir)) || !maps.Equal(beforeOther, contentsOf(t, p.other)) {
					t.Errorf("%q: a file was changed", args)
				}
			}
		})
	}
}

// TestADamagedVaultList stops rotate, because the service could not read its key
// afterwards, and not disable, which must not depend on it.
func TestADamagedVaultList(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	key, _ := setUpMode(t, p.dir)
	storeCredentials(t, p.dir, fmt.Sprintf(`{"hostname_key":%q,"#vault-names":"zz-marker"}`, key.Text()))
	before := contentsOf(t, p.dir)
	if _, err := privacyRun(t, p.settings(false, ""), nil, "rotate", newNames); !errors.Is(err, credential.ErrVaultNames) || !maps.Equal(before, contentsOf(t, p.dir)) {
		t.Errorf("rotate: %v", err)
	}
	if _, err := privacyRun(t, p.settings(false, ""), nil, "disable", clearNames); err != nil {
		t.Errorf("disable: %v", err)
	}
	if c, err := filesIn(p.dir).Contents(); !errors.Is(err, credential.ErrVaultNames) || len(c.Refs()) != 1 {
		t.Errorf("the list was changed: %v, %v", c.Refs(), err)
	}
}

// TestPrivacyChangeThatCannotFinish: each step fails once. The text says in which
// state the collector is and what to do, and names no file.
func TestPrivacyChangeThatCannotFinish(t *testing.T) {
	offerMode(t)
	noLock := func(dir func(twoPlaces) string, name string) func(*testing.T, twoPlaces) {
		return func(t *testing.T, p twoPlaces) {
			t.Helper()
			path := filepath.Join(dir(p), name)
			if err := errors.Join(remove(path), os.Mkdir(path, 0o700)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, c := range map[string]struct {
		args        []string
		spoil       func(*testing.T, twoPlaces)
		want        string
		mark, moved bool // the mark is as it was; the key of the named file was changed
	}{
		"rotate, the first step":    {[]string{"rotate", newNames}, noLock(theOther, statedir.CredentialsLock), "the present one was not changed", true, false},
		"rotate, the other place":   {[]string{"rotate", newNames}, noLock(theState, statedir.CredentialsLock), "is stored, but the change is not finished: do not start the service before this command has worked. Run it again", true, true},
		"rotate, the mark":          {[]string{"rotate", newNames}, noLock(theState, statedir.IdentityLock), "is stored, but the change is not finished: do not start the service before this command has worked. Run it again", true, true},
		"disable, the mark":         {[]string{"disable", clearNames}, noLock(theState, statedir.IdentityLock), "could not be ended; nothing was changed", true, false},
		"disable, the first place":  {[]string{"disable", clearNames}, noLock(theOther, statedir.CredentialsLock), "is not completely ended: do not start the service before this command has worked. Run it again", false, false},
		"disable, the second place": {[]string{"disable", clearNames}, noLock(theState, statedir.CredentialsLock), "is not completely ended: do not start the service before this command has worked. Run it again", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTwoPlaces(t)
			key, _ := setUpMode(t, p.dir)
			storedKeys{key: key.Text()}.keep(t, p.dir)
			storedKeys{key: key.Text()}.keep(t, p.other)
			c.spoil(t, p)
			out, err := privacyRun(t, p.settings(true, ""), nil, c.args...)
			if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), ".lock") || out != "" {
				t.Errorf("%v, output %q", err, out)
			}
			if !strings.Contains(causes(err), ".lock") {
				t.Error("no cause names a file, so this shows nothing")
			}
			if (markIn(t, p.dir) == key.ID()) != c.mark || (keysIn(t, p.other).key != key.Text()) != c.moved {
				t.Errorf("mark %q, or the key", markIn(t, p.dir))
			}
			for _, setting := range []string{"", modeMetadataOnly} {
				mode, err := modeToCollect(context.Background(), envOf(p.settings(true, setting)), true)
				if untouched := c.mark && !c.moved && setting != ""; (err == nil) != untouched || err == nil && mode.KeyID() != key.ID() {
					t.Errorf("with %q: %q, %v", setting, mode.KeyID(), err)
				}
			}
		})
	}
}

// TestPrivacyChangeBesideRenewals: a service without the lock renews its
// certificate again and again while the command runs in another process. The change
// and the last certificate are both there.
func TestPrivacyChangeBesideRenewals(t *testing.T) {
	for _, args := range [][]string{{"rotate", newNames}, {"disable", clearNames}} {
		t.Run(args[0], func(t *testing.T) {
			f := newEnrolledFixture(t, clock.System{}, 0)
			key, _ := setUpMode(t, f.dir)
			store, err := identity.Load(f.dir)
			if err != nil {
				t.Fatal(err)
			}
			cmd, out := runElsewhere(t, f.dir, nil, args...)
			last := renewUntilEnded(t, f, store, cmd, out.String)
			id, stored := markIn(t, f.dir), storedKey(t, f.dir).ID()
			if id != stored || id == key.ID() || (id == "") != (args[0] == "disable") {
				t.Errorf("mark %q, key %q", id, stored)
			}
			if _, err := identity.Load(f.dir); err != nil || !strings.Contains(contentsOf(t, f.dir)["identity.pem"], last) {
				t.Errorf("the last certificate is not there: %v", err)
			}
		})
	}
}

// renewUntilEnded renews until cmd has ended, and some more, and returns the last
// certificate.
func renewUntilEnded(t *testing.T, f *enrolledFixture, store *identity.Store, cmd *exec.Cmd, out func() string) (last string) {
	t.Helper()
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	for after := 0; after < 3; {
		last = renew(t, f.core, store)
		// Not at once again: the command asks for the same lock only now and then.
		time.Sleep(100 * time.Millisecond)
		select {
		case err := <-ended:
			if err != nil {
				t.Fatalf("%v: %s", err, out())
			}
			ended = nil
		default:
		}
		if ended == nil {
			after++
		}
	}
	return last
}

// TestRotateAgainWithTheSettings: a rotation without the settings of the service is
// run again with them, as its text says. The key that names were sent with is not
// pushed out by a third one, and the service starts. The same when the first run
// was told that the key is lost, although the service has it.
func TestRotateAgainWithTheSettings(t *testing.T) {
	offerMode(t)
	for name, c := range map[string]struct {
		inState, named bool // where the old key is
		args           []string
	}{
		"the old key in both": {true, true, nil},
		"none named":          {true, false, nil},
		"said to be lost":     {false, true, []string{"--key-lost"}},
	} {
		p := newTwoPlaces(t)
		old, _ := setUpMode(t, p.dir)
		has := func(there bool) storedKeys {
			if !there {
				return noFile
			}
			return storedKeys{key: old.Text()}
		}
		has(c.inState).keep(t, p.dir)
		has(c.named).keep(t, p.other)
		if out, err := privacyRun(t, p.settings(false, ""), nil, append([]string{"rotate", newNames}, c.args...)...); err != nil || !strings.Contains(out, "run the command again with the same settings") {
			t.Fatalf("%s: %v, %s", name, err, out)
		}
		first := markIn(t, p.dir)
		service := envOf(p.settings(true, modeMetadataOnly))
		if _, err := modeToCollect(context.Background(), service, true); err == nil || c.named && !strings.Contains(err.Error(), "begun and not finished. Run \"meiscope-collector privacy rotate\" again") {
			t.Errorf("%s: the service in between: %v", name, err)
		}
		if _, err := privacyRun(t, p.settings(true, ""), nil, "rotate", newNames); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if mode, err := modeToCollect(context.Background(), service, true); err != nil || mode.KeyID() != first {
			t.Errorf("%s: the service: %q, want %q, %v", name, mode.KeyID(), first, err)
		}
		if _, previous := keyNow(p.other); previous.ID() != old.ID() {
			t.Errorf("%s: the key that names were sent with is lost", name)
		}
	}
}

// TestDisableAfterABegunRotationIsKilled: the command takes the rotation back before
// it touches the mark. Killed there, or before the key, it can run again, and in the
// end the key that names were sent with is the previous one.
func TestDisableAfterABegunRotationIsKilled(t *testing.T) {
	for name, c := range map[string]struct {
		lock    string
		reached func(t *testing.T, p twoPlaces, was privacy.Key) bool
	}{
		"before the mark": {statedir.IdentityLock, func(_ *testing.T, p twoPlaces, was privacy.Key) bool {
			key, _ := keyNow(p.dir)
			return key.ID() == was.ID()
		}},
		"before the rotation is taken back": {statedir.CredentialsLock, func(t *testing.T, p twoPlaces, _ privacy.Key) bool {
			t.Helper()
			return !lockelsewhere.Free(t, p.dir, statedir.PrivacyLock)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTwoPlaces(t)
			was, _ := setUpMode(t, p.dir)
			storedKeys{key: privacy.NewKey().Text(), previous: was.Text()}.keep(t, p.dir)
			release := lockelsewhere.Hold(t, p.dir, c.lock, statedir.Exclusive)
			cmd, _ := runElsewhere(t, p.dir, nil, "disable", clearNames)
			eventually(t, "the command waits", func() bool { return c.reached(t, p, was) })
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			release()
			if markIn(t, p.dir) != was.ID() {
				t.Fatal("the mark is gone already")
			}
			if _, err := loadPrivacy(context.Background(), envOf(p.settings(false, "")), true); err == nil {
				t.Error("host names are sent")
			}
			if _, err := privacyRun(t, p.settings(false, ""), nil, "disable", clearNames); err != nil {
				t.Fatal(err)
			}
			if got := keysIn(t, p.dir); got != (storedKeys{previous: was.Text()}) {
				t.Error("the key that names were sent with is not the previous one")
			}
		})
	}
}

// TestInitDuringARotation: it names the command that goes on, and not one that then
// refuses.
func TestInitDuringARotation(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	was, _ := setUpMode(t, p.dir)
	storedKeys{key: privacy.NewKey().Text(), previous: was.Text()}.keep(t, p.dir)
	before := contentsOf(t, p.dir)
	if _, err := setUp(t, p.settings(false, ""), nil); err == nil || !strings.Contains(err.Error(), "run privacy rotate again to finish it, or privacy disable to go on without this mode; nothing was changed") || strings.Contains(err.Error(), "--key-lost") {
		t.Errorf("%v", err)
	}
	if !maps.Equal(before, contentsOf(t, p.dir)) {
		t.Error("a file was changed")
	}
	if _, err := privacyRun(t, p.settings(false, ""), nil, "rotate", newNames); err != nil {
		t.Errorf("as it says: %v", err)
	}
}

// TestTheWayOnIsNamed: wherever the key is missing, wrong or damaged, the text names
// a command, and that command works.
func TestTheWayOnIsNamed(t *testing.T) {
	offerMode(t)
	const lost = "meiscope-collector privacy rotate --key-lost\": every host then gets a new name"
	p := newTwoPlaces(t)
	for name, keys := range map[string]storedKeys{
		"no file": noFile, "no key": {}, "another key": {key: privacy.NewKey().Text()}, "a damaged key": {key: "x"},
	} {
		start := func() error {
			_, err := modeToCollect(context.Background(), envOf(p.settings(false, modeMetadataOnly)), true)
			return err
		}
		setMark(t, p.dir, privacy.NewKey().ID())
		keys.keep(t, p.dir)
		if err := start(); err == nil || !strings.Contains(err.Error(), lost) || !strings.Contains(errorText(err), lost) || strings.Contains(errorText(err), p.dir) {
			t.Errorf("%s: start: %v; in the log: %s", name, err, errorText(err))
		}
		if _, err := setUp(t, p.settings(false, ""), nil); err == nil || !strings.Contains(err.Error(), lost) {
			t.Errorf("%s: init: %v", name, err)
		}
		if _, err := privacyRun(t, p.settings(false, ""), nil, "rotate", newNames, "--key-lost"); err != nil || start() != nil {
			t.Errorf("%s: as it says: %v, %v", name, err, start())
		}
	}
	// Without a mark rotate is no way on.
	setMark(t, p.dir, "")
	storedKeys{key: "x"}.keep(t, p.dir)
	if _, err := setUp(t, p.settings(false, ""), nil); err == nil || !strings.Contains(err.Error(), "run privacy disable, which removes the damaged key, and then this command again") || strings.Contains(err.Error(), "--key-lost") {
		t.Errorf("no mark, a damaged key: %v", err)
	}
	out, err := privacyRun(t, p.settings(false, ""), nil, "disable", clearNames)
	if err != nil || !strings.Contains(out, "was damaged and was removed") || strings.Contains(out, "stays") {
		t.Errorf("%v, %s", err, out)
	}
	if _, err := setUp(t, p.settings(false, ""), nil); err != nil {
		t.Errorf("as it says: %v", err)
	}
}

// TestTheWayOnWorks: whatever the two places have, a command that the start or init
// names is not refused by the collector, and afterwards it collects. A key that is
// here is never called lost, and is not left behind.
func TestTheWayOnWorks(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	a, b, c := privacy.NewKey(), privacy.NewKey(), privacy.NewKey()
	all := map[string]storedKeys{
		"no file": noFile, "no key": {}, "the key": {key: a.Text()}, "both": {key: a.Text(), previous: b.Text()},
		"previous only": {previous: b.Text()}, "the key as previous": {previous: a.Text()},
		"another": {key: c.Text()}, "another, both": {key: c.Text(), previous: b.Text()}, "rotation begun": {key: c.Text(), previous: a.Text()},
		"damaged": {key: "x"}, "damaged, the key as previous": {key: "x", previous: a.Text()}, "damaged, both": {key: "x", previous: b.Text()},
	}
	told := map[string]int{}
	for _, elsewhere := range []bool{false, true} {
		for used, inUse := range all {
			for other, inState := range all {
				if !elsewhere && other != "no file" {
					continue // there is one place only
				}
				put := func() {
					setMark(t, p.dir, a.ID())
					inState.keep(t, p.dir)
					inUse.keep(t, p.used(elsewhere))
				}
				start := func() error {
					_, err := modeToCollect(context.Background(), envOf(p.settings(elsewhere, modeMetadataOnly)), true)
					return err
				}
				for from, try := range map[string]func() error{
					"start": start,
					"init":  func() error { _, err := setUp(t, p.settings(elsewhere, ""), nil); return err },
					"init, wrong key": func() error {
						_, err := setUp(t, p.settings(elsewhere, ""), strings.NewReader(c.Text()), "--key-file", "-")
						return err
					},
				} {
					put()
					err := try()
					if err == nil || errors.Is(err, credential.ErrOtherHostnameKey) {
						continue
					}
					var args []string
					switch text := errorText(err); {
					case strings.Contains(text, "privacy rotate --key-lost"):
						args = []string{"rotate", newNames, "--key-lost"}
					case strings.Contains(text, "privacy init\" without --key-file"):
						args = []string{"init"}
					case strings.Contains(text, "privacy rotate"):
						args = []string{"rotate", newNames}
					default:
						t.Errorf("%s, used %q, in the state directory %q: no way on: %s", from, used, other, text)
						continue
					}
					told[strings.Join(args, " ")]++
					if _, err := privacyRun(t, p.settings(elsewhere, ""), nil, args...); err != nil {
						t.Errorf("%s, used %q, in the state directory %q: it names %q, which says: %v", from, used, other, args, err)
					} else if err := start(); err != nil {
						t.Errorf("%s, used %q, in the state directory %q: after %q: %v", from, used, other, args, err)
					} else if args[0] == "init" && markIn(t, p.dir) != a.ID() {
						t.Errorf("%s, used %q, in the state directory %q: init changed the key", from, used, other)
					}
				}
			}
		}
	}
	if len(told) != 3 {
		t.Errorf("not every way was tried: %v", told)
	}
}

// TestTheInstallGuideLoadsTheSettings: a plain sudo command does not see the settings
// of the service, and would leave the key that they name in use.
func TestTheInstallGuideLoadsTheSettings(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "install.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, _ := strings.Cut(string(b), "\n### End metadata-only mode\n")
	section, _, found := strings.Cut(section, "\n### ")
	if !found {
		t.Fatal("the section is not there")
	}
	commands := 0
	for line := range strings.Lines(section) {
		if strings.HasPrefix(line, "sudo ") && strings.Contains(line, "privacy ") {
			commands++
			if !strings.HasPrefix(line, "sudo sh -c 'set -a; . /etc/meiscope-collector/collector.env; meiscope-collector privacy ") {
				t.Errorf("without the settings of the service: %s", line)
			}
		}
	}
	if commands == 0 || !strings.Contains(section, "**A credential file is there and cannot be read.**") {
		t.Error("the command, or the way on with a file that cannot be read, is missing")
	}
}

// TestPrivacyChangeThatAPowerLossCanUndo: each write works and is not known to be on
// the disk. The text says so, and never that nothing was changed.
func TestPrivacyChangeThatAPowerLossCanUndo(t *testing.T) {
	offerMode(t)
	notSynced := fmt.Errorf("%w: /zz-marker", fsutil.ErrNotSynced)
	keys, mark, unmark := changeHostnameKeys, changeMark, removeMark
	t.Cleanup(func() { changeHostnameKeys, changeMark, removeMark = keys, mark, unmark })
	const again = "do not start the service before this command has worked. Run it again"
	for name, c := range map[string]struct {
		args   []string
		begun  bool
		failAt int // which write of a credential file; 0 is the mark
		want   string
		never  string
	}{
		"rotate, the first write": {[]string{"rotate", newNames}, false, 1, "the new hostname key is stored, but the change is not finished: " + again, "was not changed"},
		"rotate, the other place": {[]string{"rotate", newNames}, false, 2, "the new hostname key is stored, but the change is not finished: " + again, "was not changed"},
		"rotate, the mark":        {[]string{"rotate", newNames}, false, 0, "Do not run the command again: every host would get another name once more", "Run it again"},
		"disable, a rotation":     {[]string{"disable", clearNames}, true, 1, "it could not be taken back. Run the command again", "nothing was changed"},
		"disable, the mark":       {[]string{"disable", clearNames}, false, 0, "is not completely ended: " + again, "nothing was changed"},
		"disable, the first key":  {[]string{"disable", clearNames}, false, 1, "is not completely ended: " + again, "nothing was changed"},
		"disable, the second key": {[]string{"disable", clearNames}, false, 2, "is not completely ended: " + again, "nothing was changed"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTwoPlaces(t)
			key, _ := setUpMode(t, p.dir)
			storedKeys{key: key.Text()}.keep(t, p.dir)
			storedKeys{key: key.Text()}.keep(t, p.other)
			if c.begun {
				storedKeys{key: privacy.NewKey().Text(), previous: key.Text()}.keep(t, p.other)
			}
			writes, failed := 0, false
			changeHostnameKeys = func(l *credential.Locked, create bool, edit func(*credential.HostnameKeys)) error {
				err := keys(l, create, edit)
				if writes++; err == nil && writes == c.failAt {
					failed = true
					return notSynced
				}
				return err
			}
			late := func(err error) error {
				if err == nil && c.failAt == 0 {
					failed = true
					return notSynced
				}
				return err
			}
			changeMark = func(dir, from, to string, since time.Time) error { return late(mark(dir, from, to, since)) }
			removeMark = func(dir, from string) error { return late(unmark(dir, from)) }
			out, err := privacyRun(t, p.settings(true, ""), nil, c.args...)
			if !errors.Is(err, fsutil.ErrNotSynced) || !failed || out != "" {
				t.Fatalf("%v, output %q", err, out)
			}
			if !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), c.never) || !strings.Contains(err.Error(), "not safe from a power loss") || strings.Contains(err.Error(), "nothing is collected") {
				t.Errorf("%v", err)
			}
			changeHostnameKeys, changeMark, removeMark = keys, mark, unmark
			if c.args[0] == "disable" { // as it says
				if _, err := privacyRun(t, p.settings(true, ""), nil, c.args...); err != nil {
					t.Error(err)
				}
				if _, err := loadPrivacy(context.Background(), envOf(p.settings(true, "")), true); err != nil {
					t.Error(err)
				}
			}
			if c.args[0] == "rotate" && c.failAt != 0 { // as it says
				stored, _ := keyNow(p.other)
				if _, err := privacyRun(t, p.settings(true, ""), nil, c.args...); err != nil || markIn(t, p.dir) != stored.ID() {
					t.Errorf("again: %v", err)
				}
			}
			if _, previous := keyNow(p.other); previous.ID() != key.ID() {
				t.Error("the key that names were sent with is lost")
			}
		})
	}
}

// TestWhatAChangeCosts: who runs a command is told before it what cannot be undone.
func TestWhatAChangeCosts(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"rotate"}, []string{"every host gets a new name", "cannot be converted", "Only one earlier key is kept", "Results that wait on this host are dropped"}},
		{[]string{"disable"}, []string{"from the next start of the service, the collector sends host names as they are"}},
		{[]string{"disable", "--delete-key"}, []string{"from the next start of the service, the collector sends host names as they are", "nobody can look up the old names any more"}},
	} {
		_, err := privacyRun(t, p.settings(false, ""), nil, c.args...)
		for _, want := range c.want {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%q: %q is missing: %v", c.args, want, err)
			}
		}
	}
	// Before the first write rotate says what to do when it ends without a message.
	var out, errb strings.Builder
	if err := privacyCmd(context.Background(), []string{"rotate", newNames}, mustNotRead{t}, &out, &errb, envOf(p.settings(false, ""))); err != nil {
		t.Fatal(err)
	}
	if s := errb.String(); !strings.Contains(s, "start the service first: if it collects, the change is complete\nand must not be run again") || !strings.HasPrefix(out.String(), "The change of the hostname key is complete.") {
		t.Errorf("%s\n%s", s, out.String())
	}
	if !strings.Contains(privacyUsage, "start the service first: if it collects, the change is complete") {
		t.Error("the usage does not say it")
	}
}

// lookWhenRead calls look at the first read.
type lookWhenRead struct {
	io.Reader
	look func()
}

func (r *lookWhenRead) Read(p []byte) (int, error) {
	if r.look != nil {
		r.look()
		r.look = nil
	}
	return r.Reader.Read(p)
}

// TestTheKeyIsReadBeforeTheLock: a person who types it slowly holds up nobody.
func TestTheKeyIsReadBeforeTheLock(t *testing.T) {
	offerMode(t)
	for _, args := range [][]string{{"init"}, {"rotate", newNames}} {
		p := newTwoPlaces(t)
		if args[0] == "rotate" {
			setUpMode(t, p.dir)
		}
		read := false
		in := &lookWhenRead{strings.NewReader(privacy.NewKey().Text()), func() {
			read = true
			if !lockelsewhere.Free(t, p.dir, statedir.PrivacyLock) {
				t.Errorf("%s: the lock is held while the key is read", args[0])
			}
		}}
		if _, err := privacyRun(t, p.settings(false, ""), in, append(args, "--key-file", "-")...); err != nil || !read {
			t.Errorf("%s: %v, read %v", args[0], err, read)
		}
	}
}

// TestDisableWithoutTheSettings: a rotation was cut in the file that the settings
// name. Without them the command cannot see the key that names were sent with, and
// says so before the mark, which tells the two keys apart, is gone.
func TestDisableWithoutTheSettings(t *testing.T) {
	p := newTwoPlaces(t)
	old, begun := privacy.NewKey(), privacy.NewKey()
	setMark(t, p.dir, old.ID())
	noFile.keep(t, p.dir)
	storedKeys{key: begun.Text(), previous: old.Text()}.keep(t, p.other)
	before := contentsOf(t, p.dir)
	for _, args := range [][]string{{"disable", clearNames}, {"disable", clearNames, "--delete-key"}} {
		_, err := privacyRun(t, p.settings(false, ""), nil, args...)
		if err == nil || !strings.Contains(err.Error(), "run the command with the same settings") || !strings.Contains(err.Error(), "nothing was changed") || !maps.Equal(before, contentsOf(t, p.dir)) {
			t.Fatalf("%q: %v", args, err)
		}
	}
	if _, err := privacyRun(t, p.settings(true, ""), nil, "disable", clearNames); err != nil {
		t.Fatalf("as it says: %v", err)
	}
	if got := keysIn(t, p.other); got != (storedKeys{previous: old.Text()}) {
		t.Error("the key that names were sent with is lost")
	}
}

// TestDisableAfterAnOldIdentity: the identity files of before a rotation were put
// back. rotate finishes with the key in use. disable cannot know that it was in
// use, so it names the key that it removes, also when it then cannot go on.
func TestDisableAfterAnOldIdentity(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	pem := filepath.Join(p.dir, "identity.pem")
	backup := contentsOf(t, p.dir)["identity.pem"]
	if _, err := privacyRun(t, p.settings(false, ""), nil, "rotate", newNames); err != nil {
		t.Fatal(err)
	}
	inUse := storedKey(t, p.dir)
	putBack := func() {
		t.Helper()
		if err := os.WriteFile(pem, []byte(backup), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	putBack()
	if _, err := privacyRun(t, p.settings(false, ""), nil, "rotate", newNames); err != nil || markIn(t, p.dir) != inUse.ID() || storedKey(t, p.dir).ID() != inUse.ID() {
		t.Fatalf("rotate does not finish with the key in use: %v", err)
	}
	putBack()
	was := removeMark
	t.Cleanup(func() { removeMark = was })
	removeMark = func(string, string) error { return errors.New("zz-marker") }
	_, told, err := privacyRunBoth(t, p.settings(false, ""), nil, "disable", clearNames)
	if err == nil || !strings.Contains(told, inUse.ID()) {
		t.Errorf("%v: %s", err, told)
	}
	if strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("a key was removed: %v", err)
	}
}

// TestEnrolledAgainDuringARotation: the mark is gone with the old identity, and with
// it which of the two keys was in use. init keeps both, and disable names the one
// that it removes.
func TestEnrolledAgainDuringARotation(t *testing.T) {
	offerMode(t)
	p := newTwoPlaces(t)
	old, begun := privacy.NewKey(), privacy.NewKey()
	both := storedKeys{key: begun.Text(), previous: old.Text()}
	setMark(t, p.dir, "")
	both.keep(t, p.dir)
	if _, err := setUp(t, p.settings(false, ""), nil); err != nil || keysIn(t, p.dir) != both || markIn(t, p.dir) != begun.ID() {
		t.Errorf("init: %v", err)
	}
	setMark(t, p.dir, "")
	out, err := privacyRun(t, p.settings(false, ""), nil, "disable", clearNames)
	if err != nil || !strings.Contains(out, "(id "+old.ID()+")") || keysIn(t, p.dir) != (storedKeys{previous: begun.Text()}) {
		t.Errorf("disable: %v: %s", err, out)
	}
}

// TestDisableWithAnUnreadableFile: the text names two ways on, and both work.
func TestDisableWithAnUnreadableFile(t *testing.T) {
	for _, way := range []string{"put back", "moved away"} {
		p := newTwoPlaces(t)
		key, _ := setUpMode(t, p.dir)
		storedKeys{key: key.Text()}.keep(t, p.other)
		src := filesIn(p.other)
		backup := contentsOf(t, p.other)
		if err := os.WriteFile(src.Path, []byte("zz-marker"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := privacyRun(t, p.settings(true, ""), nil, "disable", clearNames)
		if err == nil || !strings.Contains(err.Error(), "Put it and its key file back from your backup, or move both away, and run the command again; nothing was changed") {
			t.Errorf("%v", err)
		}
		if way == "put back" {
			for name, content := range backup {
				if err := os.WriteFile(filepath.Join(p.other, name), []byte(content), 0o600); err != nil { //nolint:gosec // a file of the test
					t.Fatal(err)
				}
			}
		} else if err := errors.Join(os.Remove(src.Path), os.Remove(src.IdentityPath)); err != nil {
			t.Fatal(err)
		}
		if _, err := privacyRun(t, p.settings(true, ""), nil, "disable", clearNames); err != nil || markIn(t, p.dir) != "" {
			t.Errorf("%s: %v", way, err)
		}
	}
}

// TestDisableWithAnUnreadableFileInOnePlace: no settings name another file. Once both
// files are away the key of the mark is in no place, so only --key-lost goes on, and
// the text has to name it before the files are moved.
func TestDisableWithAnUnreadableFileInOnePlace(t *testing.T) {
	const way = "or, without a backup, move both away and run the command again: with the settings of the service if it has " + envCredentialFile + " and " + envCredentialKey + ", and otherwise with --key-lost; nothing was changed"
	p := newTwoPlaces(t)
	setUpMode(t, p.dir)
	src := filesIn(p.dir)
	if err := os.WriteFile(src.Path, []byte("zz-marker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := privacyRun(t, p.settings(false, ""), nil, "disable", clearNames); err == nil || !strings.Contains(err.Error(), way) {
		t.Errorf("%v", err)
	}
	if err := errors.Join(os.Remove(src.Path), os.Remove(src.IdentityPath)); err != nil {
		t.Fatal(err)
	}
	if _, err := privacyRun(t, p.settings(false, ""), nil, "disable", clearNames); err == nil || !strings.Contains(err.Error(), "add --key-lost; nothing was changed") {
		t.Errorf("without the flag: %v", err)
	}
	if _, err := privacyRun(t, p.settings(false, ""), nil, "disable", clearNames, "--key-lost"); err != nil || markIn(t, p.dir) != "" {
		t.Errorf("as it says: %v", err)
	}
}

// TestDisableAfterTwoRotations: the identity files are older than two changes of the
// key. rotate cannot finish and must not be given --key-lost: that would give every
// host another name. disable keeps the key in use, as install.md says.
func TestDisableAfterTwoRotations(t *testing.T) {
	offerMode(t)
	for _, elsewhere := range []bool{false, true} {
		p := newTwoPlaces(t)
		first, second, inUse := privacy.NewKey(), privacy.NewKey(), privacy.NewKey()
		setMark(t, p.dir, first.ID())
		stored := storedKeys{key: inUse.Text(), previous: second.Text()}
		stored.keep(t, p.used(elsewhere))
		if _, err := privacyRun(t, p.settings(elsewhere, ""), nil, "rotate", newNames); err == nil || !strings.Contains(err.Error(), "is not here") || keysIn(t, p.used(elsewhere)) != stored {
			t.Errorf("rotate: %v", err)
		}
		args := []string{"disable", clearNames}
		if _, err := privacyRun(t, p.settings(elsewhere, ""), nil, args...); !elsewhere {
			if err == nil || !strings.Contains(err.Error(), "add --key-lost") {
				t.Errorf("disable: %v", err)
			}
			if _, err := privacyRun(t, p.settings(elsewhere, ""), nil, append(args, "--key-lost")...); err != nil {
				t.Errorf("disable --key-lost: %v", err)
			}
		} else if err != nil {
			t.Errorf("disable with the settings: %v", err)
		}
		if got := keysIn(t, p.used(elsewhere)); got != (storedKeys{previous: inUse.Text()}) || markIn(t, p.dir) != "" {
			t.Error("the key in use is lost, or the mark is still there")
		}
	}
}

// TestTheRemovedKeyIsToldFirst: the id of the new key of a rotation that is taken back
// is told before the write. However that write ends, no later run can tell it.
func TestTheRemovedKeyIsToldFirst(t *testing.T) {
	was := changeHostnameKeys
	t.Cleanup(func() { changeHostnameKeys = was })
	for name, fail := range map[string]func(func() error) error{
		"not synced":  func(write func() error) error { return errors.Join(write(), fsutil.ErrNotSynced) },
		"not written": func(func() error) error { return errors.New("zz-marker") },
	} {
		for _, elsewhere := range []bool{false, true} {
			p := newTwoPlaces(t)
			old, begun := privacy.NewKey(), privacy.NewKey()
			setMark(t, p.dir, old.ID())
			storedKeys{key: begun.Text(), previous: old.Text()}.keep(t, p.used(elsewhere))
			changeHostnameKeys = func(l *credential.Locked, create bool, edit func(*credential.HostnameKeys)) error {
				return fail(func() error { return was(l, create, edit) })
			}
			_, told, err := privacyRunBoth(t, p.settings(elsewhere, ""), nil, "disable", clearNames)
			if err == nil || strings.Count(told, begun.ID()) != 1 || strings.Contains(told, "was removed") {
				t.Errorf("%s: %v: %q", name, err, told)
			}
			changeHostnameKeys = was
			if _, err := privacyRun(t, p.settings(elsewhere, ""), nil, "disable", clearNames); err != nil || keysIn(t, p.used(elsewhere)) != (storedKeys{previous: old.Text()}) {
				t.Errorf("%s, again: %v", name, err)
			}
		}
	}
}

// TestAKeyInBothPlacesIsToldOnce: a key that was replaced and then given again by hand
// is the new key in one file and has another place in the other. It is told only when
// it goes, once, and as one that names were sent with.
func TestAKeyInBothPlacesIsToldOnce(t *testing.T) {
	old, again := privacy.NewKey(), privacy.NewKey()
	begun := storedKeys{key: again.Text(), previous: old.Text()}
	for _, c := range []struct {
		name         string
		named, state storedKeys
		told         int
	}{
		{"it stays", begun, storedKeys{previous: again.Text()}, 0},
		{"it goes with the present key", begun, storedKeys{key: old.Text(), previous: again.Text()}, 1},
		{"it goes, the other way round", storedKeys{key: old.Text(), previous: again.Text()}, begun, 1},
		{"it stays, the other way round", storedKeys{previous: again.Text()}, begun, 0},
		{"it is the key there", begun, storedKeys{key: again.Text()}, 0},
		{"it is the key there, the other way round", storedKeys{key: again.Text()}, begun, 0},
	} {
		p := newTwoPlaces(t)
		setMark(t, p.dir, old.ID())
		c.named.keep(t, p.other)
		c.state.keep(t, p.dir)
		out, told, err := privacyRunBoth(t, p.settings(true, ""), nil, "disable", clearNames)
		if err != nil || strings.Count(told, again.ID()) != 0 || strings.Count(out, again.ID()) != c.told {
			t.Errorf("%s: %v\n%s\n%s", c.name, err, told, out)
		}
		there := false
		for _, dir := range []string{p.dir, p.other} {
			k := keysIn(t, dir)
			there = there || k.key == again.Text() || k.previous == again.Text()
		}
		if there != (c.told == 0) {
			t.Errorf("%s: it is there: %t", c.name, there)
		}
	}
}

// TestEveryRemovedKeyIsNamed: each place can lose an earlier key of its own.
func TestEveryRemovedKeyIsNamed(t *testing.T) {
	offerMode(t)
	for _, args := range [][]string{{"disable", clearNames}, {"rotate", newNames}} {
		p := newTwoPlaces(t)
		key, one, two := privacy.NewKey(), privacy.NewKey(), privacy.NewKey()
		setMark(t, p.dir, key.ID())
		storedKeys{key: key.Text(), previous: one.Text()}.keep(t, p.other)
		storedKeys{key: key.Text(), previous: two.Text()}.keep(t, p.dir)
		out, err := privacyRun(t, p.settings(true, ""), nil, args...)
		if err != nil || !strings.Contains(out, "(id "+one.ID()+")") || !strings.Contains(out, "(id "+two.ID()+")") {
			t.Errorf("%q: %v: %s", args, err, out)
		}
	}
}

// TestKeyLostIsInTheHelp: the flag and when it is needed.
func TestKeyLostIsInTheHelp(t *testing.T) {
	var out, help strings.Builder
	if err := privacyCmd(context.Background(), []string{"disable", "--help"}, mustNotRead{t}, &out, &help, envOf(nil)); !errors.Is(err, flag.ErrHelp) {
		t.Fatal(err)
	}
	const line = "privacy disable --confirm-clear-names [--key-lost] [--delete-key]"
	_, disable, _ := strings.Cut(help.String(), "\ndisable ends the mode")
	if !strings.Contains(help.String(), line) || !strings.Contains(disable, "  --key-lost              only when the command asks for it: the present key is lost for\n                          good") {
		t.Error(help.String())
	}
	if _, err := privacyRun(t, map[string]string{envStateDir: t.TempDir()}, nil, "disable", "extra"); err == nil || !strings.Contains(err.Error(), line) {
		t.Errorf("%v", err)
	}
}

// TestDeleteADamagedEarlierKey: it is told what was removed.
func TestDeleteADamagedEarlierKey(t *testing.T) {
	p := newTwoPlaces(t)
	setMark(t, p.dir, "")
	storedKeys{previous: "x"}.keep(t, p.dir)
	out, err := privacyRun(t, p.settings(false, ""), nil, "disable", clearNames, "--delete-key")
	if err != nil || !strings.Contains(out, "was damaged and was removed") || keysIn(t, p.dir) != (storedKeys{}) {
		t.Errorf("%v: %s", err, out)
	}
}

// TestTheWayOnWithAFileThatCannotBeRead: the file that the service uses is there and
// cannot be read (its key file is another one). Whatever the state directory has, the
// start and init name a way on that the collector does not refuse, and afterwards it
// collects. The log text holds no path (#105 S1 and S2).
func TestTheWayOnWithAFileThatCannotBeRead(t *testing.T) {
	offerMode(t)
	a, b, c := privacy.NewKey(), privacy.NewKey(), privacy.NewKey()
	inState := map[string]storedKeys{
		"no file": noFile, "no key": {}, "the key": {key: a.Text()}, "both": {key: a.Text(), previous: b.Text()},
		"another": {key: c.Text()}, "rotation begun": {key: c.Text(), previous: a.Text()},
		"damaged": {key: "x"}, "damaged, the key as previous": {key: "x", previous: a.Text()},
	}
	told := map[string]int{}
	for _, elsewhere := range []bool{false, true} {
		for other, keys := range inState {
			if !elsewhere && other != "no file" {
				continue // there is one place only
			}
			for _, from := range []string{"start", "init"} {
				p := newTwoPlaces(t)
				setMark(t, p.dir, a.ID())
				keys.keep(t, p.dir)
				storedKeys{key: a.Text()}.keep(t, p.used(elsewhere))
				wrongKeyFile(t, p.used(elsewhere))
				start := func() error {
					_, err := modeToCollect(context.Background(), envOf(p.settings(elsewhere, modeMetadataOnly)), true)
					return err
				}
				var err error
				if from == "start" {
					err = start()
				} else {
					_, err = setUp(t, p.settings(elsewhere, ""), nil)
				}
				what := fmt.Sprintf("%s, one place %v, in the state directory %q", from, !elsewhere, other)
				if err == nil {
					t.Errorf("%s: a file that cannot be read was taken", what)
					continue
				}
				text := errorText(err)
				if strings.Contains(text, p.dir) || strings.Contains(text, p.other) {
					t.Errorf("%s: the log text has a path: %s", what, text)
				}
				if strings.Contains(text, "move both away") {
					src := filesIn(p.used(elsewhere))
					if err := errors.Join(remove(src.Path), remove(src.IdentityPath)); err != nil {
						t.Fatal(err)
					}
				}
				var args []string
				switch {
				case strings.Contains(text, "privacy rotate --key-lost"):
					args = []string{"rotate", newNames, "--key-lost"}
				case strings.Contains(text, "privacy init\" without --key-file"):
					args = []string{"init"}
				case strings.Contains(text, "privacy rotate"):
					args = []string{"rotate", newNames}
				default:
					t.Errorf("%s: no way on: %s", what, text)
					continue
				}
				told[strings.Join(args, " ")]++
				if _, err := privacyRun(t, p.settings(elsewhere, ""), nil, args...); err != nil {
					t.Errorf("%s: it names %q, which says: %v\nthe text was: %s", what, args, err, text)
				} else if err := start(); err != nil {
					t.Errorf("%s: after %q: %v", what, args, err)
				} else if args[0] == "init" && markIn(t, p.dir) != a.ID() {
					t.Errorf("%s: init changed the key", what)
				}
				if strings.Contains(text, "move both away") { // the last step it names
					var out, errb strings.Builder
					if _, err := os.Stat(filesIn(p.used(elsewhere)).IdentityPath); err != nil {
						t.Errorf("%s: the command made no key file (install.md says it does): %v", what, err)
					}
					if !strings.Contains(text, "credential set") {
						t.Errorf("%s: how to store the other credentials again is not said: %s", what, text)
					} else if err := credentialCmd(context.Background(), []string{"set", "api_token"}, strings.NewReader("one\n"), &out, &errb, envOf(p.settings(elsewhere, ""))); err != nil {
						t.Errorf("%s: credential set: %v", what, err)
					}
				}
			}
		}
	}
	if len(told) != 3 {
		t.Errorf("not every way was tried: %v", told)
	}
}

// wrongKeyFile replaces the key file in dir with another one: the credential file
// is there and cannot be read.
func wrongKeyFile(t *testing.T, dir string) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filesIn(dir).IdentityPath, []byte(id.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

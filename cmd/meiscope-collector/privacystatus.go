package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// errNotCollecting ends "privacy status" when the collector would not collect, or
// nobody can tell. The reason is in the output.
var errNotCollecting = plain("with this setup nothing is collected, or that cannot be told; the output says why")

// privacyShow is "privacy status". It says how the collector is set up, for a person
// and for a script: it returns an error when nothing would be collected or that cannot
// be told. The answer is that of the service itself, modeToCollect.
//
// A command that a person starts may not see the settings of the service, and a
// setting that is not there looks the same as one that is not seen. Without
// envPrivacyMode the answer is therefore only given when it is the same for every
// setting, and else with its condition.
func privacyShow(ctx context.Context, stdout io.Writer, getenv func(string) string) error {
	src, elsewhere, err := enrolledFiles(getenv)
	if err != nil {
		return err
	}
	lock, err := lockToRead(ctx, stateDir(getenv))
	if err != nil {
		return err
	}
	defer giveBack(lock)
	setting := strings.TrimSpace(getenv(envPrivacyMode))
	mark, marked, markErr := identity.ReadMark(stateDir(getenv))
	policy, reason := modeToCollect(ctx, getenv, true)
	if setting == "" && marked && !metadataOnlyOffered {
		reason = errModeNotOffered // the service is blocked whatever its settings are
	}
	// With a mark that is offered, the setting decides; without one only a key that is
	// there blocks for every setting.
	told := setting != "" || reason != nil && (!marked || !metadataOnlyOffered)
	if told {
		fmt.Fprintln(stdout, "Mode: "+modeText(policy, reason))
	} else {
		fmt.Fprintln(stdout, "Mode: cannot be told: the setting "+envPrivacyMode+" is not visible here. Load the settings of the service first (docs/install.md)")
		fmt.Fprintln(stdout, "If they are loaded and it is not among them: "+modeText(policy, reason))
	}
	switch {
	case markErr != nil:
		fmt.Fprintln(stdout, "Mark in identity.pem: cannot be read")
	case marked:
		fmt.Fprintln(stdout, "Mark in identity.pem: key id "+mark.KeyID+", since "+dayOf(mark.Since))
	default:
		fmt.Fprintln(stdout, "Mark in identity.pem: none")
	}
	fmt.Fprintln(stdout, "Setting "+envPrivacyMode+": "+settingText(setting))
	if elsewhere {
		fmt.Fprintln(stdout, "Credential file that the settings name: "+keysText(src))
	}
	fmt.Fprintln(stdout, "Credential file in the state directory: "+keysText(defaultFiles(getenv)))
	fmt.Fprintln(stdout, "The service reads its mode once, when it starts. What it does now: GET /status")
	if !told || reason != nil {
		return errNotCollecting
	}
	return nil
}

// dayOf is the same day wherever the command runs.
func dayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

func modeText(policy privacy.Policy, reason error) string {
	switch {
	case reason != nil:
		return "blocked, nothing is collected or sent\nReason: " + errorText(reason)
	case policy.Epoch() != privacy.ClearEpoch:
		return "metadata-only, host names are sent as hashes"
	}
	return "full, host names are sent as they are"
}

func settingText(v string) string {
	switch v {
	case "":
		return "not visible here"
	case modeFull, modeMetadataOnly:
		return v
	}
	return "not valid"
}

// keysText says which hostname keys a credential file has, by their ids.
func keysText(src credential.FileSource) string {
	p, err := placeOf(src)
	if err != nil && !errors.Is(err, credential.ErrVaultNames) {
		return "cannot be read"
	}
	key, previous := "no hostname key", "no previous key"
	switch {
	case !p.there:
		return "there is none"
	case p.key.Valid():
		key = "key id " + p.key.ID()
	case p.stored:
		key = "a damaged hostname key"
	}
	switch {
	case p.previous.Valid():
		previous = "previous key id " + p.previous.ID() + " (only for looking up old names)"
	case p.earlier:
		previous = "a damaged previous key"
	}
	return key + ", " + previous
}

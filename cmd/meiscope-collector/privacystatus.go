package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// errNotCollecting ends "privacy status" when the collector would not collect, or
// nobody can tell. The reason is in the output.
var errNotCollecting = plain("with this setup nothing is collected, or it cannot be told; the reason is in the output")

// privacyShow is "privacy status". It says how the collector is set up, for a person and for a script: it
// returns an error when nothing would be collected. The answer is that of the
// service itself, modeToCollect. A command that a person starts may not see the
// settings of the service; a missing setting is then no reason to say "blocked".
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
	mark, marked, markErr := identity.ReadMark(stateDir(getenv))
	setting := strings.TrimSpace(getenv(envPrivacyMode))
	assumed := setting == "" && marked && markErr == nil
	service := getenv
	if assumed {
		service = func(name string) string {
			if name == envPrivacyMode {
				return modeMetadataOnly
			}
			return getenv(name)
		}
	}
	policy, reason := modeToCollect(ctx, service, true)

	mode := "full: host names are sent as they are"
	switch {
	case reason != nil && assumed && !elsewhere && !errors.Is(reason, errModeNotOffered) && !rotationBegun(getenv, mark.KeyID):
		mode = "cannot be told without the settings of the service, which can name another credential file"
	case reason != nil:
		mode = "blocked: nothing is collected or sent"
	case policy.Epoch() != privacy.ClearEpoch && assumed:
		mode = "metadata-only: mark and key fit, and the service must have the setting " + envPrivacyMode + "=" + modeMetadataOnly
	case policy.Epoch() != privacy.ClearEpoch:
		mode = "metadata-only: host names are sent as hashes"
	}
	fmt.Fprintln(stdout, "Mode: "+mode)
	if reason != nil {
		fmt.Fprintln(stdout, "Reason: "+errorText(reason))
	}
	switch {
	case markErr != nil:
		fmt.Fprintln(stdout, "Mark in identity.pem: cannot be read")
	case marked:
		fmt.Fprintln(stdout, "Mark in identity.pem: key id "+mark.KeyID+", since "+mark.Since.UTC().Format("2006-01-02"))
	default:
		fmt.Fprintln(stdout, "Mark in identity.pem: none")
	}
	fmt.Fprintln(stdout, "Setting "+envPrivacyMode+": "+settingText(setting))
	if elsewhere {
		fmt.Fprintln(stdout, "Credential file that the settings name: "+keysText(src))
	}
	fmt.Fprintln(stdout, "Credential file in the state directory: "+keysText(defaultFiles(getenv)))
	fmt.Fprintln(stdout, "The service reads its mode once, when it starts. What it does now: GET /status")
	if reason != nil {
		return errNotCollecting
	}
	return nil
}

func settingText(v string) string {
	switch v {
	case "":
		return "not visible here. It is not set, or this command was started without the settings of the service"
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

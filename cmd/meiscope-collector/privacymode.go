package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// envPrivacyMode is one of the two signs of metadata-only mode, the other is
// identity.Mark. Only both together, with the right key, are the mode, and only
// neither of them is the mode that sends host names as they are.
const envPrivacyMode = "MEISCOPE_PRIVACY_MODE"

const (
	modeFull         = "full" // the same as no setting
	modeMetadataOnly = "metadata_only"
)

// metadataOnlyOffered is the one switch for metadata-only mode. It is off until
// the collector asks the core for the mode of the tenant before it sends.
// TestTheModeIsNotOffered keeps it off; only tests set it.
var metadataOnlyOffered = false

// errModeNotOffered refuses to collect in metadata-only mode while the switch is
// off, and to set it up.
var errModeNotOffered = plain("metadata-only mode is not available in this version of the collector: nothing is collected or sent while this collector is set up for it")

// modeBeforeCollecting is the mode of the log until the mode to collect in is
// known. Names are shown only when neither sign is there: what cannot be read
// may hold the mark. The answer is not good enough to collect in.
func modeBeforeCollecting(getenv func(string) string) privacy.Policy {
	if v := strings.TrimSpace(getenv(envPrivacyMode)); v != "" && v != modeFull {
		return privacy.Policy{}
	}
	if _, marked, err := identity.ReadMark(stateDir(getenv)); marked || err != nil && !errors.Is(err, fs.ErrNotExist) {
		return privacy.Policy{}
	}
	return privacy.Full()
}

// modeToCollect returns the mode to collect in, or why nothing may be
// collected. On an enrolled host the caller holds statedir.PrivacyLock, taken
// before this call: until then another process can change the answer.
func modeToCollect(ctx context.Context, getenv func(string) string, enrolled bool) (privacy.Policy, error) {
	p, err := loadPrivacy(ctx, getenv, enrolled)
	if err != nil {
		return privacy.Policy{}, err
	}
	if p.Epoch() != privacy.ClearEpoch && !metadataOnlyOffered {
		return privacy.Policy{}, errModeNotOffered
	}
	return p, nil
}

// loadPrivacy reads both signs and the key. Whatever is missing, damaged or
// does not fit is an error, and nothing is made or repaired here: a new key
// would give every host a new name.
func loadPrivacy(ctx context.Context, getenv func(string) string, enrolled bool) (privacy.Policy, error) {
	var mark identity.Mark
	marked := false
	if enrolled {
		var err error
		if mark, marked, err = identity.ReadMark(stateDir(getenv)); err != nil {
			return privacy.Policy{}, tell("nobody can tell whether host names may be sent, so nothing is collected or sent: identity.pem in the state directory cannot be read, or its mark of metadata-only mode is damaged",
				fmt.Errorf("nobody can tell whether host names may be sent, so nothing is collected or sent: %w (state directory %s)", err, stateDir(getenv)))
		}
	}
	set := false
	switch v := strings.TrimSpace(getenv(envPrivacyMode)); v {
	case "", modeFull:
	case modeMetadataOnly:
		set = true
	default:
		return privacy.Policy{}, tell(envPrivacyMode+" can be "+modeFull+" or "+modeMetadataOnly+"; nothing is collected or sent",
			fmt.Errorf("%s is %s: it can be %s or %s; nothing is collected or sent", envPrivacyMode, strconv.QuoteToASCII(platform.Clip(v, 50)), modeFull, modeMetadataOnly))
	}
	switch {
	case !marked && !set:
		return privacy.Full(), nil
	case !set:
		return privacy.Policy{}, plain("this collector is set up for metadata-only mode, but " + envPrivacyMode + "=" + modeMetadataOnly + " is missing in its settings: add it; nothing is collected or sent")
	case !marked:
		return privacy.Policy{}, plain(envPrivacyMode + " is " + modeMetadataOnly + ", but this collector is not set up for metadata-only mode: nothing is collected or sent")
	}
	key, err := hostnameKey(ctx, getenv)
	if err != nil {
		return privacy.Policy{}, err
	}
	if id := key.ID(); id != mark.KeyID {
		return privacy.Policy{}, tell("the hostname key is not the one this collector was set up with: put the right key back from your backup; nothing is collected or sent",
			fmt.Errorf("the hostname key is not the one this collector was set up with (expected id %s, found %s): put the right key back from your backup; nothing is collected or sent", mark.KeyID, id))
	}
	return privacy.MetadataOnly(key)
}

// hostnameKey reads the key from the credential file. No other source is
// asked: a vault never has it.
func hostnameKey(ctx context.Context, getenv func(string) string) (privacy.Key, error) {
	src, ok, err := fileSource(getenv)
	var text credential.Secret
	switch {
	case err != nil:
	case !ok:
		err = credential.ErrNoFile
	default:
		text, err = src.Get(ctx, credential.RefHostnameKey)
	}
	if err != nil {
		return privacy.Key{}, tell("this collector is set up for metadata-only mode, but its key (credential "+credential.RefHostnameKey+") cannot be read. Put the credential file and its key file back from your backup; nothing is collected or sent",
			fmt.Errorf("this collector is set up for metadata-only mode, but its key (credential %s) cannot be read: %w. Put the credential file and its key file back from your backup; nothing is collected or sent", credential.RefHostnameKey, err))
	}
	key, err := privacy.ParseKey(text.Reveal())
	if err != nil {
		return privacy.Key{}, fmt.Errorf("credential %s: %w; nothing is collected or sent", credential.RefHostnameKey, err)
	}
	return key, nil
}

package main

import (
	"context"
	"errors"
	"fmt"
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

// errModeUnsupported refuses to collect in a mode in which this version would
// send host names as they are.
var errModeUnsupported = errors.New("this collector is set up for metadata-only mode, which this version cannot collect in: nothing is collected or sent")

// modeToCollect returns the mode to collect in, or why nothing may be
// collected. On an enrolled host the caller holds statedir.PrivacyLock, taken
// before this call: until then another process can change the answer.
func modeToCollect(ctx context.Context, getenv func(string) string, enrolled bool) (privacy.Policy, error) {
	p, err := loadPrivacy(ctx, getenv, enrolled)
	if err != nil {
		return privacy.Policy{}, err
	}
	if p.Epoch() != privacy.Full().Epoch() {
		return privacy.Policy{}, errModeUnsupported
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
			return privacy.Policy{}, fmt.Errorf("nobody can tell whether host names may be sent, so nothing is collected or sent: %w (state directory %s)", err, stateDir(getenv))
		}
	}
	set := false
	switch v := strings.TrimSpace(getenv(envPrivacyMode)); v {
	case "", modeFull:
	case modeMetadataOnly:
		set = true
	default:
		return privacy.Policy{}, fmt.Errorf("%s is %s: it can be %s or %s; nothing is collected or sent", envPrivacyMode, strconv.QuoteToASCII(platform.Clip(v, 50)), modeFull, modeMetadataOnly)
	}
	switch {
	case !marked && !set:
		return privacy.Full(), nil
	case !set:
		return privacy.Policy{}, fmt.Errorf("this collector is set up for metadata-only mode, but %s=%s is missing in its settings: add it; nothing is collected or sent", envPrivacyMode, modeMetadataOnly)
	case !marked:
		return privacy.Policy{}, fmt.Errorf("%s is %s, but this collector is not set up for metadata-only mode: nothing is collected or sent", envPrivacyMode, modeMetadataOnly)
	}
	key, err := hostnameKey(ctx, getenv)
	if err != nil {
		return privacy.Policy{}, err
	}
	if id := key.ID(); id != mark.KeyID {
		return privacy.Policy{}, fmt.Errorf("the hostname key is not the one this collector was set up with (expected id %s, found %s): put the right key back from your backup; nothing is collected or sent", mark.KeyID, id)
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
		return privacy.Key{}, fmt.Errorf("this collector is set up for metadata-only mode, but its key (credential %s) cannot be read: %w. Put the credential file and its key file back from your backup; nothing is collected or sent", credential.RefHostnameKey, err)
	}
	key, err := privacy.ParseKey(text.Reveal())
	if err != nil {
		return privacy.Key{}, fmt.Errorf("credential %s: %w; nothing is collected or sent", credential.RefHostnameKey, err)
	}
	return key, nil
}

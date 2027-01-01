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
	"github.com/uvamai/meiscope-collector/internal/statedir"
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

// errCredentialRefused is the text of a named credential file that is there but
// refused for its owner, rights or form (for example a directory in its
// place), reported without the path.
var errCredentialRefused = errors.New("not a regular file, or its owner or rights")

// modeBeforeCollecting is the mode of the log until the mode to collect in is
// known. Names are shown only when neither sign is there: what cannot be read
// may hold the mark. The answer is not good enough to collect in.
func modeBeforeCollecting(getenv func(string) string) privacy.Policy {
	if v := strings.TrimSpace(getenv(envPrivacyMode)); v != "" && v != modeFull {
		return privacy.Policy{}
	}
	_, marked, err := identity.ReadMark(stateDir(getenv))
	if errors.Is(err, fs.ErrNotExist) {
		return privacy.Full() // not enrolled
	}
	if marked || err != nil || keyWithoutMark(getenv) != nil {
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
		if enrolled {
			if err := keyWithoutMark(getenv); err != nil {
				return privacy.Policy{}, err
			}
		}
		return privacy.Full(), nil
	case !set:
		return privacy.Policy{}, plain("this collector is set up for metadata-only mode, but " + envPrivacyMode + "=" + modeMetadataOnly + " is missing in its settings: add it; nothing is collected or sent")
	case !marked:
		return privacy.Policy{}, plain(envPrivacyMode + " is " + modeMetadataOnly + ", but this collector is not set up for metadata-only mode: run \"meiscope-collector privacy init\", or remove the setting to send host names as they are; nothing is collected or sent")
	}
	key, err := hostnameKey(ctx, getenv, mark.KeyID)
	if err != nil {
		return privacy.Policy{}, err
	}
	if id := key.ID(); id != mark.KeyID {
		if rotationBegun(getenv, mark.KeyID) {
			return privacy.Policy{}, plain("the change of the hostname key was begun and not finished. Run \"meiscope-collector privacy rotate\" again; nothing is collected or sent")
		}
		return privacy.Policy{}, tell("the hostname key is not the one this collector was set up with: put the right key back from your backup"+orKeyLost+"; nothing is collected or sent",
			fmt.Errorf("the hostname key is not the one this collector was set up with (expected id %s, found %s): put the right key back from your backup%s; nothing is collected or sent", mark.KeyID, id, orKeyLost))
	}
	return privacy.MetadataOnly(key)
}

// orKeyLost is the way on for a collector whose key nobody has any more.
const orKeyLost = ", or, if it is lost for good, run \"meiscope-collector privacy rotate --key-lost\": every host then gets a new name"

// wayOn is what to do when the backup does not have the key of the mark, markID, and
// the file that the service uses has none that can be used: the end of a sentence
// about that backup (withWay). "privacy rotate --key-lost" refuses while the key is
// still in the state directory, where a command without the settings of the service
// stores it. Every command also refuses a credential file that is there and cannot
// be read, so without a backup that file and its key file are moved away first.
func wayOn(getenv func(string) string, markID string) error {
	src, elsewhere, err := credentialFiles(getenv)
	if err != nil {
		return plain(orKeyLost)
	}
	used, err := placeOf(src)
	unread := err != nil && !errors.Is(err, credential.ErrVaultNames)
	if !elsewhere {
		if unread {
			return plain(orMoveKeyLost)
		}
		return plain(orKeyLost)
	}
	other, _ := placeOf(defaultFiles(getenv))
	switch {
	case other.begun(markID) && unread:
		return plain(orMoveAway + "\"meiscope-collector privacy rotate\" again: it finishes the change of the key that was begun, with the keys in the state directory." + storeAgain)
	case other.begun(markID):
		return plain(", or run \"meiscope-collector privacy rotate\" again: a change of the key was begun and not finished")
	case !other.key.Valid() || other.key.ID() != markID:
		if unread {
			return plain(orMoveKeyLost)
		}
		return plain(orKeyLost)
	case unread:
		return plain(orMoveAway + "\"meiscope-collector privacy init\" without --key-file: it takes the right key from " + credential.DefaultFile + " in the state directory, and no host gets a new name." + storeAgain)
	case used.stored: // "privacy init" never replaces a key, also not a damaged one
		return plain(", or run \"meiscope-collector privacy rotate\": the right key is still in " + credential.DefaultFile + " in the state directory, but every host can get a new name")
	}
	return plain(", or run \"meiscope-collector privacy init\" without --key-file: it takes the right key from " + credential.DefaultFile + " in the state directory, and no host gets a new name")
}

// The ways on when the file that the service uses is there and cannot be read.
const (
	orMoveAway    = ", or, without a backup, move both away and run "
	storeAgain    = " Then store the other credentials of that file again with \"meiscope-collector credential set\""
	orMoveKeyLost = ", or, without a backup, move both away and, if the key is lost for good, run \"meiscope-collector privacy rotate --key-lost\": every host then gets a new name." + storeAgain
)

// withWay returns err, made by plain or tell, with the text of way behind it. Both
// texts stay constant where they are written: TestLogTextsAreConstant looks at each.
func withWay(err, way error) error {
	return &toldError{text: err.Error() + way.Error(), noName: errorText(err) + errorText(way), err: err}
}

// rotationBegun reports whether "privacy rotate" has to run again: it ended between
// its steps, or it ran without the settings of the service and has not changed the
// key in the file that they name. A place that cannot be read is told by whoever
// needs it.
func rotationBegun(getenv func(string) string, markID string) bool {
	src, elsewhere, err := credentialFiles(getenv)
	if err != nil {
		return false
	}
	used, _ := placeOf(src)
	if !elsewhere {
		return used.begun(markID)
	}
	other, _ := placeOf(defaultFiles(getenv))
	return used.begun(markID) || other.begun(markID) ||
		used.key.Valid() && carriedOn([]*place{&used, &other}, markID) != nil
}

// errSetupNotFinished names the state in which the hostname key is there and the
// mark is not.
var errSetupNotFinished = plain("the setup of metadata-only mode was begun and not finished: this collector has a hostname key, but no mark in identity.pem. Run \"meiscope-collector privacy init\" again to finish it, or \"meiscope-collector privacy disable\" to go on without this mode; nothing is collected or sent")

// keyWithoutMark is asked when there is no mark. It returns errSetupNotFinished
// when the hostname key is there all the same: "privacy init" ended between its
// two steps or "privacy disable" between its own, or the host was enrolled again.
// Somebody has asked for the mode then, so host names are not sent. A credential
// file that is there and cannot be read may hold the key, and is an error too.
//
// The state directory is always looked at, also when settings name another place:
// a command that a person runs does not see the settings of the service, and
// stores the key there.
func keyWithoutMark(getenv func(string) string) error {
	src, elsewhere, err := credentialFiles(getenv)
	places := []credential.FileSource{src}
	if elsewhere {
		places = append(places, defaultFiles(getenv))
	}
	for _, place := range places {
		var key credential.Secret
		if err == nil {
			key, _, err = keyIn(place)
		}
		if err != nil && !errors.Is(err, credential.ErrVaultNames) { // the values are there all the same
			return tell("nobody can tell whether host names may be sent, so nothing is collected or sent: a credential file cannot be read. Put it and its key file back from your backup, or move both away. If the setup of metadata-only mode was begun on this collector, then run \"meiscope-collector privacy init\" before you start it: host names are sent otherwise",
				fmt.Errorf("nobody can tell whether host names may be sent, so nothing is collected or sent: %w", err))
		}
		err = nil
		if !key.Empty() {
			return errSetupNotFinished
		}
	}
	return nil
}

// keyIn returns the hostname key as it is in the credential file src, or an empty
// Secret. none means that there is no such file. With credential.ErrVaultNames the
// answer is right.
func keyIn(src credential.FileSource) (key credential.Secret, none bool, err error) {
	c, err := src.Contents()
	if errors.Is(err, credential.ErrNoFile) {
		return credential.Secret{}, true, nil
	}
	key, _ = c.Get(credential.RefHostnameKey)
	return key, false, err
}

// hostnameKey reads the key from the credential file. No other source is
// asked: a vault never has it. markID is the id of the key in the mark.
func hostnameKey(ctx context.Context, getenv func(string) string, markID string) (privacy.Key, error) {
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
		// A credential file place that the settings name and that is not there
		// has no key: the same answer as for a file without one. One that is
		// there but refused for its owner, rights or form says so. Neither ever
		// shows the path.
		named := getenv(envCredentialFile) != "" && getenv(envCredentialKey) != ""
		if named {
			switch {
			case errors.Is(err, credential.ErrNoFile):
				err = credential.ErrNotFound
			case errors.Is(err, statedir.ErrRefused) || errors.Is(err, fs.ErrPermission):
				err = errCredentialRefused
			}
		}
		unread := tell("this collector is set up for metadata-only mode, but its key (credential "+credential.RefHostnameKey+") cannot be read. Put the credential file and its key file back from your backup",
			fmt.Errorf("this collector is set up for metadata-only mode, but its key (credential %s) cannot be read: %w. Put the credential file and its key file back from your backup", credential.RefHostnameKey, err))
		return privacy.Key{}, withWay(withWay(unread, wayOn(getenv, markID)), plain("; nothing is collected or sent"))
	}
	key, err := privacy.ParseKey(text.Reveal())
	if err != nil {
		return privacy.Key{}, because("credential "+credential.RefHostnameKey+" in the credential file is damaged. Put the credential file and its key file back from your backup"+wayOn(getenv, markID).Error()+"; nothing is collected or sent", err)
	}
	return key, nil
}

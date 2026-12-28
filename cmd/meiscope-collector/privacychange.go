package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
)

// place is what one credential file says about hostname keys. A person who runs a
// command may not have the settings of the service, so there can be two places:
// the file that settings name, and the one in the state directory.
type place struct {
	src      credential.FileSource
	there    bool        // the file is there
	stored   bool        // it has a hostname key, perhaps a damaged one
	key      privacy.Key // the zero Key when there is none, or a damaged one
	previous privacy.Key // likewise
	earlier  bool        // it has a previous key, perhaps a damaged one
}

// placeOf reads src. A file that is not there is a place without a key. With
// credential.ErrVaultNames the answer is right all the same.
func placeOf(src credential.FileSource) (place, error) {
	p := place{src: src}
	c, err := src.Contents()
	switch {
	case errors.Is(err, credential.ErrNoFile):
		_, err = src.HasKeyFile() // one that cannot be used is in the way of a new key
		return p, err
	case err != nil && !errors.Is(err, credential.ErrVaultNames):
		return p, err
	}
	p.there = true
	var text credential.Secret
	text, p.stored = c.Get(credential.RefHostnameKey)
	p.key = keyOf(text)
	text, p.earlier = c.Get(credential.RefHostnameKeyPrevious)
	p.previous = keyOf(text)
	return p, err
}

// begun says that a rotation away from the key of the mark, markID, has stored its
// new key here. Any other key that does not fit the mark can come from an old
// backup, and may be the one that others know.
func (p place) begun(markID string) bool {
	return p.key.Valid() && p.key.ID() != markID && p.previous.Valid() && p.previous.ID() == markID
}

// keyOf is the key in s, or the zero Key.
func keyOf(s credential.Secret) privacy.Key {
	key, err := privacy.ParseKey(s.Reveal())
	if err != nil {
		return privacy.Key{}
	}
	return key
}

// privacyRotate stores a new key and moves the old one aside, in one write, then
// moves aside what another place has, and changes the mark last. In between the
// key does not fit the mark and nothing is collected; the same command then
// finishes with the same key.
func privacyRotate(ctx context.Context, confirmed, keyLost, readKey bool, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	if !metadataOnlyOffered {
		return because("nothing was changed", errModeNotOffered)
	}
	if !confirmed {
		return plain("every host gets a new name, and the old names cannot be converted. Results that wait on this host are dropped. Do this only when others may know the key, or when it is lost. Add --confirm-new-names; nothing was changed")
	}
	src, elsewhere, err := enrolledFiles(getenv)
	if err != nil {
		return err
	}
	given, err := givenKey(readKey, stdin, stderr)
	if err != nil {
		return err
	}
	dir := stateDir(getenv)
	lock, err := lockSetup(ctx, dir)
	if err != nil {
		return err
	}
	defer giveBack(lock)
	mark, marked, err := setupIn(dir)
	if err != nil {
		return err
	}
	if !marked {
		return plain("this collector is not set up for metadata-only mode, or its setup was not finished: run privacy init, or privacy disable to go on without this mode; nothing was changed")
	}
	used, err := placeOf(src)
	if err != nil {
		return because("a credential file cannot be used; nothing was changed", err)
	}
	places := []place{used}
	if elsewhere {
		p, err := placeOf(defaultFiles(getenv))
		if err != nil && !errors.Is(err, credential.ErrVaultNames) {
			return because("a credential file cannot be used; nothing was changed", err)
		}
		places = append(places, p)
	}
	next, old, err := nextKey(places, mark.KeyID, given, keyLost)
	if err != nil {
		return err
	}

	err = changeKeys(ctx, used, true, func(k *credential.HostnameKeys) {
		if old.Valid() {
			k.Previous = credential.NewSecret(old.Text())
		}
		k.Key = credential.NewSecret(next.Text())
	})
	switch {
	case errors.Is(err, fsutil.ErrNotSynced):
		return because(rotationNotFinished, err)
	case err != nil:
		return because("the new hostname key could not be stored; the present one was not changed", err)
	}
	for _, p := range places[1:] {
		if !p.stored {
			continue
		}
		if err := changeKeys(ctx, p, false, func(k *credential.HostnameKeys) {
			// Settings can name the file in the state directory by another path: its
			// key is the new one then.
			if now := keyOf(k.Key); !now.Valid() || now.ID() != next.ID() {
				setKeyAside(k)
			}
		}); err != nil {
			return because(rotationNotFinished, err)
		}
	}
	switch err := identity.ChangeMark(dir, mark.KeyID, next.ID(), time.Now()); {
	case errors.Is(err, fsutil.ErrNotSynced):
		return because("the new hostname key is in use now, but a power loss can still undo that. Check the disk. Do not run the command again: every host would get another name once more", err)
	case err != nil:
		return because(rotationNotFinished, err)
	}
	fmt.Fprint(stdout, rotatedText(next.ID(), elsewhere))
	return nil
}

const rotationNotFinished = "the new hostname key is stored, but the change is not finished: do not start the service before this command has worked. Run it again"

// nextKey returns the key to change to, and the one that becomes the previous key:
// the zero Key when there is none, and what is stored as such then stays. places
// has the one that the service uses first.
func nextKey(places []place, markID string, given privacy.Key, keyLost bool) (next, old privacy.Key, err error) {
	if given.Valid() && given.ID() == markID {
		return next, old, plain("this is the hostname key that this collector is set up with, and a rotation needs another one. To put a lost key back, use privacy init --key-file -; nothing was changed")
	}
	for _, p := range places {
		if !old.Valid() && p.begun(markID) {
			next, old = p.key, p.previous
		}
	}
	for _, p := range places {
		if !old.Valid() && p.key.Valid() && p.key.ID() == markID {
			old = p.key
		}
	}
	switch known := old.Valid(); {
	case !known && !keyLost:
		return next, old, plain("the hostname key that this collector was set up with is not here. If the settings of the service name another credential file, run the command with the same settings. If a backup has the key, put it back. Only if it is lost for good, add --key-lost; nothing was changed")
	case known && keyLost:
		return next, old, plain("the hostname key is not lost: run the command without --key-lost; nothing was changed")
	case !known:
		old = places[0].key
	}
	if given.Valid() {
		next = given
	}
	if !next.Valid() {
		next = privacy.NewKey()
	}
	return next, old, nil
}

// privacyDisable takes the mark away and then the key, in every place. In between
// a key without a mark is there and nothing is collected; the same command then
// goes on, and "privacy init" goes back to the mode with the same key.
//
// It works also while the mode is not offered: there is no other way back for a
// collector that has the key or the mark.
func privacyDisable(ctx context.Context, confirmed, deleteKey bool, stdout io.Writer, getenv func(string) string) error {
	if !confirmed {
		if deleteKey {
			return plain(toClearNames + "With --delete-key nobody can look up the old names any more without a backup of the key. Add --confirm-clear-names; nothing was changed")
		}
		return plain(toClearNames + "Add --confirm-clear-names; nothing was changed")
	}
	src, elsewhere, err := enrolledFiles(getenv)
	if err != nil {
		return err
	}
	dir := stateDir(getenv)
	lock, err := lockSetup(ctx, dir)
	if err != nil {
		return err
	}
	defer giveBack(lock)
	mark, marked, err := setupIn(dir)
	if err != nil {
		return err
	}
	files := []credential.FileSource{src}
	if elsewhere {
		files = append(files, defaultFiles(getenv))
	}
	var places []place // those with something to change
	for _, f := range files {
		p, err := placeOf(f)
		if err != nil && !errors.Is(err, credential.ErrVaultNames) {
			return because("nobody can tell whether the hostname key is in a credential file that cannot be read; nothing was changed", err)
		}
		if p.stored || deleteKey && p.earlier {
			places = append(places, p)
		}
	}
	if !marked && len(places) == 0 {
		fmt.Fprint(stdout, "Metadata-only mode is not set up here; nothing was changed.\n"+otherFileText(elsewhere))
		return nil
	}
	if marked {
		err := identity.RemoveMark(dir, mark.KeyID)
		if errors.Is(err, fsutil.ErrNotSynced) {
			return because(notDisabled, err)
		}
		if err != nil {
			return because("metadata-only mode could not be ended; nothing was changed", err)
		}
	}
	for _, p := range places {
		if err := changeKeys(ctx, p, false, func(k *credential.HostnameKeys) {
			if deleteKey {
				*k = credential.HostnameKeys{}
			} else if !k.Key.Empty() {
				setKeyAside(k)
			}
		}); err != nil {
			return because(notDisabled, err)
		}
	}
	fmt.Fprint(stdout, disabledText(deleteKey, elsewhere))
	return nil
}

const toClearNames = "after this, from the next start of the service, the collector sends host names as they are. "

const notDisabled = "metadata-only mode is not completely ended, and nothing is collected before it is. Run the command again"

// setKeyAside makes the key the previous one. A damaged key can look up nothing,
// so it goes, and the previous one stays.
func setKeyAside(k *credential.HostnameKeys) {
	if keyOf(k.Key).Valid() {
		k.Previous = k.Key
	}
	k.Key = credential.Secret{}
}

// changeKeys changes the hostname keys in p. create makes what is missing. The
// caller holds statedir.PrivacyLock; the lock of the file is given back before
// this returns.
func changeKeys(ctx context.Context, p place, create bool, edit func(*credential.HostnameKeys)) error {
	return p.src.WithLock(ctx, create, func(l *credential.Locked) error {
		if create && !p.there {
			if has, err := p.src.HasKeyFile(); err != nil {
				return err
			} else if !has {
				if err := credential.InitIdentity(p.src.IdentityPath); err != nil {
					return err
				}
			}
		}
		return l.ChangeHostnameKeys(create, edit)
	})
}

// otherFileText is for a person who does not have the settings of the service.
func otherFileText(elsewhere bool) string {
	if elsewhere {
		return ""
	}
	return "If the service has the settings " + envCredentialFile + " and " + envCredentialKey + ",\n" +
		"it can have a hostname key elsewhere: run the command again with the same settings.\n"
}

func rotatedText(keyID string, elsewhere bool) string {
	return "This collector has a new hostname key.\n" +
		"Key id: " + keyID + " (the same on every collector that has the same key)\n\n" +
		"Do this now, before you start the service:\n" +
		"1. Back up the key: " + keyFilesText(elsewhere) + ", both together.\n" +
		"   Meiscope does not have the key and cannot restore it.\n" +
		"2. Change to the same key on every other collector that had the old one, with\n" +
		"   privacy rotate --confirm-new-names --key-file -\n" +
		"3. Start the service.\n\n" +
		"Every host gets a new name. Locations under the old names stay in Meiscope until\n" +
		"somebody retires them there. The old key stays in the credential file, only for\n" +
		"looking up old names. Results that waited on this host are dropped at the next run\n" +
		"and read again where the source still has them.\n" + otherFileText(elsewhere)
}

func disabledText(deleted, elsewhere bool) string {
	key := "The hostname key stays in the credential file as the previous key, only for looking\n" +
		"up old names. To delete it too, run the command again with --delete-key.\n"
	if deleted {
		key = "The hostname key was deleted, and the one before it. Without a backup nobody can\n" +
			"look up the old names any more, and a later setup gives every host another name.\n"
	}
	return "Metadata-only mode has ended on this collector.\n\n" +
		"1. Remove the line " + envPrivacyMode + "=" + modeMetadataOnly + " from the settings of the\n" +
		"   service (collector.env). With it nothing is collected.\n" +
		"2. Start the service. From then on host names are sent as they are.\n\n" +
		key +
		"Results that waited on this host are dropped at the next run and read again where\n" +
		"the source still has them.\n" + otherFileText(elsewhere)
}

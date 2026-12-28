package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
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

// The last step of each change. Variables for tests of a file that was written and
// is not known to be on the disk (fsutil.ErrNotSynced).
var (
	changeMark         = identity.ChangeMark
	removeMark         = identity.RemoveMark
	changeHostnameKeys = (*credential.Locked).ChangeHostnameKeys
)

// privacyRotate stores a new key and moves the old one aside, in one write, then
// moves aside what another place has, and changes the mark last. In between the
// key does not fit the mark and nothing is collected; the same command then
// finishes with the same key.
func privacyRotate(ctx context.Context, confirmed, keyLost, readKey bool, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	if !metadataOnlyOffered {
		return because("nothing was changed", errModeNotOffered)
	}
	if !confirmed {
		return plain("every host gets a new name, and the old names cannot be converted. Only one earlier key is kept for looking them up. Results that wait on this host are dropped. Do this only when others may know the key, or when it is lost. Add --confirm-new-names; nothing was changed")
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
	places := []*place{&used}
	if elsewhere {
		p, err := placeOf(defaultFiles(getenv))
		if err != nil && !errors.Is(err, credential.ErrVaultNames) {
			return because("a credential file cannot be used; nothing was changed", err)
		}
		places = append(places, &p)
	}
	n, err := nextKey(places, mark.KeyID, given, keyLost)
	if err != nil {
		return err
	}
	before := keysOf(places)
	unused := map[string]bool{}
	for _, p := range places {
		if p.begun(mark.KeyID) {
			unused[p.key.ID()] = true
		}
	}

	// Whoever does not see the last message must not begin a second rotation.
	fmt.Fprint(stderr, "Changing the hostname key. If this command ends without the message \"The change of the\n"+
		"hostname key is complete\", start the service first: if it collects, the change is complete\n"+
		"and must not be run again. If it does not, run the same command again.\n")
	err = changeKeys(ctx, &used, true, func(k *credential.HostnameKeys) {
		if n.old.Valid() {
			k.Previous = credential.NewSecret(n.old.Text())
		}
		k.Key = credential.NewSecret(n.key.Text())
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
			if now := keyOf(k.Key); !now.Valid() || now.ID() != n.key.ID() {
				setKeyAside(k)
			}
		}); err != nil {
			return because(rotationNotFinished, err)
		}
	}
	switch err := changeMark(dir, mark.KeyID, n.key.ID(), time.Now()); {
	case errors.Is(err, fsutil.ErrNotSynced):
		return because("the new hostname key is in use now, but a power loss can still undo that. Check the disk. Do not run the command again: every host would get another name once more", err)
	case err != nil:
		return because(rotationNotFinished, err)
	}
	fmt.Fprint(stdout, rotatedText(n, lost(before, keysOf(places)), unused, places, elsewhere))
	return nil
}

const rotationNotFinished = "the new hostname key is stored, but the change is not finished: do not start the service before this command has worked. Run it again"

// rotation is what one run of "privacy rotate" changes to.
type rotation struct {
	key privacy.Key
	// old becomes the previous key: the zero Key when there is none, and what is
	// stored as such then stays.
	old      privacy.Key
	finishes bool // key was stored by an earlier run
	// key is the one of the mark and was only copied into the file that the service
	// uses. Nobody can tell whether the service had it before.
	copied bool
}

// nextKey chooses the key to change to. places has the one that the service uses
// first.
func nextKey(places []*place, markID string, given privacy.Key, keyLost bool) (n rotation, err error) {
	used := places[0]
	if waits := carriedOn(places, markID); waits != nil {
		// A third key would push out the one in the named file, and names can have
		// been sent with that one.
		if given.Valid() && given.ID() != markID {
			return n, plain("the credential file that the settings name does not have the present hostname key yet: run the command without --key-file first; nothing was changed")
		}
		n = rotation{key: waits.key, old: used.key, finishes: true}
		// Otherwise this is the second half of a rotation away from used.key.
		n.copied = !used.key.Valid() || !waits.previous.Valid() || waits.previous.ID() != used.key.ID()
		if !n.old.Valid() {
			n.old = waits.previous
		}
	} else if given.Valid() && given.ID() == markID {
		return n, plain("this is the hostname key that this collector is set up with, and a rotation needs another one. To put a lost key back, use privacy init --key-file -; nothing was changed")
	}
	for _, p := range places {
		if given.Valid() && p.previous.Valid() && given.ID() == p.previous.ID() {
			return n, plain("this is an earlier hostname key of this collector, which was replaced and may be known to others: take another one; nothing was changed")
		}
		if !n.old.Valid() && p.begun(markID) {
			n = rotation{key: p.key, old: p.previous, finishes: true}
		}
	}
	for _, p := range places {
		if !n.old.Valid() && p.key.Valid() && p.key.ID() == markID {
			n.old = p.key
		}
	}
	switch known := n.old.Valid(); {
	case !known && !keyLost:
		return n, plain("the hostname key that this collector was set up with is not here. If the settings of the service name another credential file, run the command with the same settings. If a backup has the key, put it back. Only if it is lost for good, add --key-lost; nothing was changed")
	case known && keyLost:
		return n, plain("the hostname key is not lost: run the command without --key-lost; nothing was changed")
	case !known:
		n.old = used.key
	}
	if given.Valid() && (!n.finishes || given.ID() != n.key.ID()) {
		n.key, n.finishes = given, false
	}
	if !n.key.Valid() {
		n.key = privacy.NewKey()
	}
	return n, nil
}

// carriedOn returns the place in the state directory when an earlier run without the
// settings of the service ended there: it has the key of the mark, and the file
// that the settings name has another one, or none although there was one before.
func carriedOn(places []*place, markID string) *place {
	if len(places) != 2 {
		return nil
	}
	used, other := places[0], places[1]
	if !other.key.Valid() || other.key.ID() != markID || used.begun(markID) {
		return nil
	}
	if used.key.Valid() && used.key.ID() != markID || !used.key.Valid() && other.previous.Valid() {
		return other
	}
	return nil
}

// privacyDisable takes the mark away and then the key, in every place. In between
// a key without a mark is there and nothing is collected; the same command then
// goes on, and "privacy init" goes back to the mode with the same key.
//
// A rotation that was begun is taken back first: without the mark nobody could tell
// any more which of the two keys was used. The new one was not, unless the mark
// comes from an old backup, so its id is told before it goes.
//
// For the same reason the mark stays when its key is not here and another file, of
// settings that this run does not see, can have it.
//
// It works also while the mode is not offered: there is no other way back for a
// collector that has the key or the mark.
func privacyDisable(ctx context.Context, confirmed, keyLost, deleteKey bool, stdout, stderr io.Writer, getenv func(string) string) error {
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
	var places []*place
	toDo := marked
	for _, f := range files {
		p, err := placeOf(f)
		if err != nil && !errors.Is(err, credential.ErrVaultNames) {
			// Once they are away, the key of the mark is not here and the stop below asks
			// for more, unless settings name another file.
			way := "or move both away, and run the command again"
			if !elsewhere {
				way = "or, without a backup, move both away and run the command again: with the settings of the service if it has " + envCredentialFile + " and " + envCredentialKey + ", and otherwise with --key-lost"
			}
			return because("nobody can tell whether the hostname key is in a credential file that cannot be read. Put it and its key file back from your backup, "+way+"; nothing was changed", err)
		}
		places = append(places, &p)
		toDo = toDo || p.stored || deleteKey && p.earlier
	}
	if !toDo {
		fmt.Fprint(stdout, "Metadata-only mode is not set up here; nothing was changed.\n"+otherFileText(elsewhere))
		return nil
	}
	if here := keysOf(places); marked && !elsewhere && !keyLost && !here.used[mark.KeyID] && !here.earlier[mark.KeyID] {
		return plain("the hostname key that this collector was set up with is not here. If the service has the settings " + envCredentialFile + " and " + envCredentialKey + ", run the command with the same settings: without them it cannot tell which key in that file was used. If the service does not have them and the key is lost for good, add --key-lost; nothing was changed")
	}
	takenBack, told := false, map[string]bool{}
	if marked {
		for _, p := range places {
			if !p.begun(mark.KeyID) {
				continue
			}
			// Before the write: when that is done and then fails, or the process is
			// killed, no later run finds the id. A key that another place has for
			// another reason is not gone, and disabledText names it if it goes there.
			if id := p.key.ID(); !told[id] && (deleteKey || !keptIn(places, id, mark.KeyID)) {
				told[id] = true
				fmt.Fprint(stderr, "Removing the hostname key with the id "+id+".\n"+newKeyText)
			}
			takenBack = true
			if err := changeKeys(ctx, p, false, func(k *credential.HostnameKeys) {
				if keyOf(k.Previous).ID() == mark.KeyID { // not when another path to the file was changed
					*k = credential.HostnameKeys{Key: k.Previous}
				}
			}); err != nil {
				return because("metadata-only mode was not ended: a change of the hostname key was begun, and it could not be taken back. Run the command again", err)
			}
		}
	}
	before := keysOf(places)
	if marked {
		err := removeMark(dir, mark.KeyID)
		if errors.Is(err, fsutil.ErrNotSynced) {
			return because(notDisabled, err)
		}
		if err != nil && takenBack {
			return because("metadata-only mode could not be ended; only the change of the hostname key that was begun was taken back. Run the command again", err)
		}
		if err != nil {
			return because("metadata-only mode could not be ended; nothing was changed", err)
		}
	}
	for _, p := range places {
		if !p.stored && (!deleteKey || !p.earlier) {
			continue
		}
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
	fmt.Fprint(stdout, disabledText(before, keysOf(places), deleteKey, elsewhere))
	return nil
}

const toClearNames = "after this, from the next start of the service, the collector sends host names as they are. "

// It does not say that nothing is collected: a mark that is gone while no key was
// there stops nothing.
const notDisabled = "metadata-only mode is not completely ended: do not start the service before this command has worked. Run it again"

// foundKeys is what the places have together.
type foundKeys struct {
	used, earlier map[string]bool // ids of the hostname keys and of the previous ones
	// There is a hostname key, or a previous one, that cannot be used.
	damaged, damagedEarlier bool
}

func keysOf(places []*place) foundKeys {
	f := foundKeys{used: map[string]bool{}, earlier: map[string]bool{}}
	for _, p := range places {
		if p.key.Valid() {
			f.used[p.key.ID()] = true
		}
		if p.previous.Valid() {
			f.earlier[p.previous.ID()] = true
		}
		f.damaged = f.damaged || p.stored && !p.key.Valid()
		f.damagedEarlier = f.damagedEarlier || p.earlier && !p.previous.Valid()
	}
	return f
}

// keptIn reports whether a place has the key with this id otherwise than as the new
// key of a rotation that was begun there.
func keptIn(places []*place, id, markID string) bool {
	return slices.ContainsFunc(places, func(p *place) bool {
		return p.previous.Valid() && p.previous.ID() == id || p.key.Valid() && p.key.ID() == id && !p.begun(markID)
	})
}

// lost returns the ids of the keys that were there before and are in no place any
// more.
func lost(before, after foundKeys) []string {
	ids := map[string]bool{}
	for _, had := range []map[string]bool{before.used, before.earlier} {
		for id := range had {
			if !after.used[id] && !after.earlier[id] {
				ids[id] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(ids))
}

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
// this returns. Afterwards p is what the file has.
func changeKeys(ctx context.Context, p *place, create bool, edit func(*credential.HostnameKeys)) error {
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
		var now credential.HostnameKeys
		if err := changeHostnameKeys(l, create, func(k *credential.HostnameKeys) { edit(k); now = *k }); err != nil {
			return err
		}
		p.there, p.stored, p.earlier = true, !now.Key.Empty(), !now.Previous.Empty()
		p.key, p.previous = keyOf(now.Key), keyOf(now.Previous)
		return nil
	})
}

// otherFileText is for a person who does not have the settings of the service.
func otherFileText(elsewhere bool) string {
	if elsewhere {
		return ""
	}
	return "If the service has the settings " + envCredentialFile + " and " + envCredentialKey + ",\n" +
		"a hostname key can still be in the file that they name, and this command did not look\n" +
		"there: run the command again with the same settings.\n"
}

// keyDroppedText is for a key that names were sent with, or can have been.
func keyDroppedText(id string) string {
	return "Only one earlier key is kept: an older hostname key was removed (id " + id + ").\n" +
		"Without a backup nobody can look up the names that were sent with it any more.\n"
}

// newKeyDroppedText is for the new key of a rotation that was begun and did not come
// to its end.
func newKeyDroppedText(id string) string {
	return "The hostname key with the id " + id + " was removed.\n" + newKeyText
}

const newKeyText = "It came from a change of the key that was begun and not finished, so no name was sent\n" +
	"with it. Only if identity.pem was put back from an older backup since then, names can\n" +
	"have been sent with it, and nobody can look them up without a backup of that key.\n"

// rotatedText is the last text of a rotation. dropped has the ids of the keys that
// are gone, and unused those of keys that were stored and not in use yet.
func rotatedText(n rotation, dropped []string, unused map[string]bool, places []*place, elsewhere bool) string {
	text := "The change of the hostname key is complete.\n"
	names := "Every host gets a new name. "
	switch {
	case n.copied:
		text += "The key was here already, in " + credential.DefaultFile + " in the state directory, and no other\n" +
			"one was made. If it is the key that you wanted to replace, run this command\n" +
			"again.\n"
		names = "If the service used another key until now, every host gets a new name.\n"
	case n.finishes:
		text += "The key was stored by an earlier run, and no other one was made.\n"
	}
	text += "Key id: " + n.key.ID() + " (the same on every collector that has the same key)\n\n" +
		"Do this now, before you start the service:\n" +
		"1. Back up the key: " + keyFilesText(elsewhere) + ", both together.\n" +
		"   Meiscope does not have the key and cannot restore it.\n" +
		"2. Change to the same key on every other collector that had the old one, with\n" +
		"   privacy rotate --confirm-new-names --key-file -\n" +
		"   (privacy export writes the key for them)\n" +
		"3. Start the service.\n\n" +
		names + "Locations under the old names stay in Meiscope until\n" +
		"somebody retires them there. Results that waited on this host are dropped at the next\n" +
		"run and read again where the source still has them.\n"
	switch {
	case n.old.Valid():
		text += "The key that was here before stays in the credential file as the previous key, only for\n" +
			"looking up old names.\n"
	case places[0].previous.Valid():
		text += "The lost key was not found here, so its names cannot be looked up. An earlier key stays\n" +
			"in the credential file as the previous key, only for looking up old names.\n"
	case slices.ContainsFunc(places, func(p *place) bool { return p.previous.Valid() }):
		text += "The lost key was not found here, so its names cannot be looked up. An earlier key stays\n" +
			"in " + credential.DefaultFile + " in the state directory as the previous key, only for looking up\n" +
			"old names.\n"
	default:
		text += "No earlier key was found here, so old names cannot be looked up without a backup.\n"
	}
	for _, id := range dropped {
		if unused[id] {
			text += newKeyDroppedText(id)
		} else {
			text += keyDroppedText(id)
		}
	}
	return text + otherFileText(elsewhere)
}

func disabledText(before, after foundKeys, deleteKey, elsewhere bool) string {
	text := "Metadata-only mode has ended on this collector.\n\n" +
		"1. Remove the line " + envPrivacyMode + "=" + modeMetadataOnly + " from the settings of the\n" +
		"   service (collector.env). With it nothing is collected.\n" +
		"2. Start the service. From then on host names are sent as they are.\n\n"
	switch had := len(before.used)+len(before.earlier) != 0; {
	case !had && !before.damaged && (!deleteKey || !before.damagedEarlier):
		text += "No hostname key was found here, so none was kept or deleted.\n"
	case !had:
		text += "The hostname key here was damaged and was removed. It could not look up any name.\n"
	case deleteKey:
		text += "Every hostname key that was found here was deleted, the previous one too. Without a\n" +
			"backup nobody can look up the old names any more, and a later setup gives every host\n" +
			"another name.\n"
	case len(before.used) == 0:
		text += "No usable hostname key was found here. An earlier one stays in the credential file as\n" +
			"the previous key, only for looking up old names. To delete it too, run the command\n" +
			"again with --delete-key.\n"
	default:
		text += "The hostname key stays in the credential file as the previous key, only for looking\n" +
			"up old names. To delete it too, run the command again with --delete-key.\n"
		for _, id := range lost(before, after) {
			text += keyDroppedText(id)
		}
	}
	return text + "Results that waited on this host are dropped at the next run and read again where\n" +
		"the source still has them.\n" + otherFileText(elsewhere)
}

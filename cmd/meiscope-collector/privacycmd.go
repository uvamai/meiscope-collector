package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

const privacyUsage = `Usage: meiscope-collector privacy init [--key-file -]

Sets this collector up for metadata-only mode. Stop the service and every other
command of the collector first.

  --key-file -   use the key of another collector, read from standard input
`

// setupWait is how long a command that changes the mode waits for the
// processes that collect. A variable for tests.
var setupWait = statedir.LockWait

// privacyCmd changes how this collector is set up for metadata-only mode. No
// error of it holds a path, a host name, or anything that was typed: a person
// can put the key itself in a wrong place of the command line.
func privacyCmd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	if len(args) == 0 || args[0] != "init" {
		return plain("usage: privacy init [--key-file -]")
	}
	flags := flag.NewFlagSet("privacy init", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // it repeats what was typed
	keyFile := flags.String("key-file", "", "")
	err := flags.Parse(args[1:])
	readKey := false
	flags.Visit(func(*flag.Flag) { readKey = true })
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stderr, privacyUsage)
		return err
	case err != nil || flags.NArg() != 0:
		return plain("usage: privacy init [--key-file -]; nothing was changed")
	case readKey && *keyFile != "-": // also when it is empty, as an unset variable of a shell
		return plain("--key-file can only be -: the key is read from standard input; nothing was changed")
	}
	return privacyInit(ctx, readKey, stdin, stdout, stderr, getenv)
}

// privacyInit makes or takes the key and stores it, then sets the mark, and
// reports success only after both. Between the two the collector is in the state
// that keyWithoutMark finds: nothing is collected, and running the command again
// finishes it with the same key.
func privacyInit(ctx context.Context, readKey bool, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	if !metadataOnlyOffered {
		return because("nothing was changed", errModeNotOffered)
	}
	dir := stateDir(getenv)
	// Before the lock, so that no lock file is left where no collector is.
	if enrolled, err := identity.Exists(dir); err != nil {
		return because("the state directory could not be read: run the command as root or as the user of the service, or check MEISCOPE_STATE_DIR; nothing was changed", err)
	} else if !enrolled {
		return plain("this collector is not enrolled: run enrol first; nothing was changed")
	}
	src, elsewhere, err := credentialFiles(getenv)
	if err != nil {
		return because("set both "+envCredentialFile+" and "+envCredentialKey+", or neither; nothing was changed", err)
	}
	var given privacy.Key
	if readKey {
		text, err := readValue(stdin, stderr, "hostname key")
		if err != nil {
			return because("the hostname key could not be read from standard input; nothing was changed", err)
		}
		if given, err = privacy.ParseKey(text); err != nil {
			return because("nothing was changed", err)
		}
	}

	lock, err := lockSetup(ctx, dir)
	if err != nil {
		return err
	}
	defer giveBack(lock)
	// Only now: until the lock was there another command could change both.
	if _, err := identity.Inspect(dir); err != nil {
		return because("the identity in the state directory cannot be used; nothing was changed", err)
	}
	mark, marked, err := identity.ReadMark(dir)
	if err != nil {
		return because("nothing was changed", err)
	}
	if !marked {
		mark = identity.Mark{}
	}
	var waiting credential.Secret
	if elsewhere {
		if waiting, _, err = keyIn(defaultFiles(getenv)); err != nil && !errors.Is(err, credential.ErrVaultNames) {
			return keyNotSetUp(err)
		}
	}
	key, err := setUpKey(ctx, src, mark.KeyID, given, waiting)
	if err != nil {
		return keyNotSetUp(err)
	}
	if _, err := identity.SetMark(dir, key.ID(), time.Now()); err != nil {
		return because("the key is stored, but metadata-only mode is not set up: do not start the service before this command has worked. Run it again", err)
	}
	fmt.Fprint(stdout, setUpText(key.ID(), elsewhere))
	return nil
}

// lockSetup takes statedir.PrivacyLock alone, so that nothing collects and no
// other command changes the setup.
func lockSetup(ctx context.Context, dir string) (*statedir.Lock, error) {
	d, err := statedir.Open(dir)
	if err != nil {
		return nil, because("the state directory cannot be used; nothing was changed", err)
	}
	defer func() { _ = d.Close() }()
	l, err := d.Lock(ctx, statedir.PrivacyLock, statedir.Exclusive, setupWait)
	if errors.Is(err, statedir.ErrLocked) {
		return nil, because("stop the service first (on Linux: systemctl stop meiscope-collector), and every other command of the collector, also in other containers that use the same state directory; nothing was changed", err)
	}
	if err != nil {
		return nil, because("the lock of the state directory cannot be taken; nothing was changed", err)
	}
	return l, nil
}

// setUpKey returns the key of this collector, which is in the credential file src
// afterwards (chooseKey). When it refuses, no file or directory was made.
//
// The caller holds statedir.PrivacyLock. The lock of the credential file is given
// back before this returns, because the lock for the mark comes before it. The
// errors can name files: only keyNotSetUp makes a text of them.
func setUpKey(ctx context.Context, src credential.FileSource, markID string, given privacy.Key, waiting credential.Secret) (key privacy.Key, err error) {
	choose := func() (withFile bool, err error) {
		stored, none, err := keyIn(src)
		if err != nil {
			return false, err
		}
		if none {
			if withFile, err = src.HasKeyFile(); err != nil {
				return false, err
			}
		} else {
			withFile = true
		}
		key, err = chooseKey(markID, stored, given, waiting)
		return withFile, err
	}
	// First without the lock, whose directory and file would be made for it.
	if _, err := choose(); err != nil {
		return privacy.Key{}, err
	}
	err = src.WithLock(ctx, true, func(l *credential.Locked) error {
		withFile, err := choose()
		if err == nil && !withFile {
			err = credential.InitIdentity(src.IdentityPath)
		}
		if err != nil {
			return err
		}
		// Also when it is there: an earlier try may have ended before the file was
		// safe from a power loss, and the mark must never outlive its key.
		return l.KeepHostnameKey(key.Text())
	})
	if err != nil {
		return privacy.Key{}, err
	}
	return key, nil
}

// chooseKey returns the stored key, or else the given one, the one that waits in
// the state directory although settings name another place, or a new one. A stored
// key is never replaced. With markID, the id of the key in a mark that is there,
// no key is made and no other one is taken: every host would get a new name.
func chooseKey(markID string, stored credential.Secret, given privacy.Key, waiting credential.Secret) (privacy.Key, error) {
	key := given
	if stored.Empty() && !given.Valid() {
		stored = waiting
	}
	if !stored.Empty() {
		var err error
		if key, err = privacy.ParseKey(stored.Reveal()); err != nil {
			return privacy.Key{}, because("credential "+credential.RefHostnameKey+" in the credential file", err)
		}
		if given.Valid() && given.ID() != key.ID() {
			return privacy.Key{}, credential.ErrOtherHostnameKey
		}
	}
	switch {
	case markID != "" && !key.Valid():
		return privacy.Key{}, plain("this collector is set up for metadata-only mode, but its key is gone: put the credential file and its key file back from your backup, or give the key with --key-file -")
	case markID != "" && key.ID() != markID:
		return privacy.Key{}, plain("this is not the hostname key that this collector was set up with")
	case !key.Valid():
		return privacy.NewKey(), nil
	}
	return key, nil
}

// keyNotSetUp is the error for a key that was not stored, or perhaps not for good.
func keyNotSetUp(err error) error {
	if errors.Is(err, fsutil.ErrNotSynced) {
		return because("the key is stored, but a power loss can still remove it, and metadata-only mode is not set up: nothing is collected or sent from now on. Do not start the service before this command has worked. Run it again", err)
	}
	return because("metadata-only mode was not set up. Do not start the service before this command has worked", err)
}

// because returns err with a text that starts with the constant what and goes on
// with what errorText knows of err, if anything.
func because(what string, err error) error {
	if known := knownTexts(err, 0); len(known) != 0 {
		what += ": " + strings.Join(known, "; ")
	}
	return &toldError{text: what, noName: what, err: err}
}

func setUpText(keyID string, elsewhere bool) string {
	files := credential.DefaultFile + " and " + credential.DefaultKeyFile + " in the state directory"
	note := "   If the service has the settings " + envCredentialFile + " and " + envCredentialKey + ",\n" +
		"   it looks for the key elsewhere and will not start to collect.\n"
	if elsewhere {
		files, note = "the files named by "+envCredentialFile+" and "+envCredentialKey, ""
	}
	return "This collector is set up for metadata-only mode.\n" +
		"Key id: " + keyID + " (the same on every collector that has the same key)\n\n" +
		"Do this now, before you start the service:\n" +
		"1. Back up the key: " + files + ", both together.\n" +
		"   Meiscope does not have the key and cannot restore it. With a new key every host\n" +
		"   gets a new name.\n" + note +
		"2. Add this line to the settings of the service (collector.env):\n" +
		"   " + envPrivacyMode + "=" + modeMetadataOnly + "\n" +
		"3. Start the service.\n\n" +
		"Certificates are still sent as they are, with the names in them.\n"
}

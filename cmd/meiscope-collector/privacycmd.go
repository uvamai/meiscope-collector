package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/uvamai/meiscope-collector/internal/credential"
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
	switch err := flags.Parse(args[1:]); {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stderr, privacyUsage)
		return err
	case err != nil || flags.NArg() != 0:
		return plain("usage: privacy init [--key-file -]; nothing was changed")
	case *keyFile != "" && *keyFile != "-":
		return plain("--key-file can only be -: the key is read from standard input; nothing was changed")
	}
	return privacyInit(ctx, *keyFile == "-", stdin, stdout, stderr, getenv)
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
	key, err := setUpKey(ctx, src, mark.KeyID, given)
	if err != nil {
		return err
	}
	if _, err := identity.SetMark(dir, key.ID(), time.Now()); err != nil {
		return because("the key is stored, but metadata-only mode is not set up: nothing is collected or sent until this command has worked. Run it again", err)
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

// setUpKey returns the key of this collector, which is in the credential file
// afterwards: the one that is there, or given, or a new one. A key that is there
// is never replaced. With markID, the id of the key in a mark that is there, no
// key is made and no other one is taken: every host would get a new name.
//
// The caller holds statedir.PrivacyLock. The lock of the credential file is given
// back before this returns, because the lock for the mark comes before it.
func setUpKey(ctx context.Context, src credential.FileSource, markID string, given privacy.Key) (privacy.Key, error) {
	key := given
	err := src.WithLock(ctx, true, func(l *credential.Locked) error {
		c, err := l.Contents()
		none := errors.Is(err, credential.ErrNoFile)
		if err != nil && !none {
			return err
		}
		if text, ok := c.Get(credential.RefHostnameKey); ok {
			stored, err := privacy.ParseKey(text.Reveal())
			if err != nil {
				return because("credential "+credential.RefHostnameKey, err)
			}
			if given.Valid() && given.ID() != stored.ID() {
				return credential.ErrOtherHostnameKey
			}
			key = stored
		}
		switch {
		case markID != "" && !key.Valid():
			return plain("this collector is set up for metadata-only mode, but its key is gone: put the credential file and its key file back from your backup, or give the key with --key-file -")
		case markID != "" && key.ID() != markID:
			return plain("this is not the hostname key that this collector was set up with")
		case !key.Valid():
			key = privacy.NewKey()
		}
		if none {
			if err := makeCredentialKey(src); err != nil {
				return err
			}
		}
		// Also when it is there: an earlier try may have ended before the file was
		// safe from a power loss, and the mark must never outlive its key.
		return l.KeepHostnameKey(key.Text())
	})
	if err != nil {
		return privacy.Key{}, because("metadata-only mode was not set up", err)
	}
	return key, nil
}

// makeCredentialKey makes the key file of a credential file that does not exist
// yet, unless "credential init" has made it.
func makeCredentialKey(src credential.FileSource) error {
	_, err := os.Lstat(src.IdentityPath)
	if errors.Is(err, fs.ErrNotExist) {
		return credential.InitIdentity(src.IdentityPath)
	}
	return err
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

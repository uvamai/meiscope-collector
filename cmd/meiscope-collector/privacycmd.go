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
       meiscope-collector privacy rotate --confirm-new-names [--key-lost] [--key-file -]
       meiscope-collector privacy export --out FILE|-
       meiscope-collector privacy status
       meiscope-collector privacy disable --confirm-clear-names [--key-lost] [--delete-key]
       meiscope-collector privacy lookup --names FILE|- [h1:...]

Shows or changes how this collector is set up for metadata-only mode. Before init,
rotate and disable stop the service and every other command of the collector. The
service can go on during export and status.

init sets the mode up.
  --key-file -            use the key of another collector, read from standard input

rotate replaces the hostname key. Every host gets a new name. Only the key before the
new one is kept, for looking up old names. If the command ends without its last
message, start the service first: if it collects, the change is complete, and
another run would give every host another name once more.
  --confirm-new-names     required
  --key-lost              only when the command asks for it: the present key is lost for
                          good
  --key-file -            use the new key of another collector, read from standard input

export writes the hostname key for your other collectors. Whoever has the key can find
out host names from their hashes.
  --out FILE              make this file, readable for you only; it must not exist:
                          an existing file or directory is refused, never replaced,
                          and nothing is written
  --out -                 write to standard output, for a pipe into the command of
                          your vault. A terminal, a file or a socket as standard
                          output is refused. Through docker, kubectl, ssh or
                          PowerShell this command sees only a pipe: what is at its
                          end, a screen or a file, then gets the key
                          The command cannot see whether the command behind the
                          pipe made a file or refused to (an existing file, for
                          example): look at the file and compare the key id

status shows how the mode is set up, without any key. It ends with an error when
nothing would be collected, or when that cannot be told because the settings of the
service are not loaded.

disable ends the mode. From the next start host names are sent as they are.
  --confirm-clear-names   required
  --key-lost              only when the command asks for it: the present key is lost for
                          good
  --delete-key            also delete the hostname key and the one before it. Without
                          a backup nobody can look up the old names any more
`

// setupWait is how long a command that changes the mode waits for the
// processes that collect. A variable for tests.
var setupWait = statedir.LockWait

// privacyCmd shows or changes how this collector is set up for metadata-only mode. No
// error of it holds a path, a host name, or anything that was typed: a person
// can put the key itself in a wrong place of the command line.
func privacyCmd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	command := ""
	if len(args) != 0 {
		command, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet("privacy", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // it repeats what was typed
	var keyFile, out, names string
	var confirmed, keyLost, deleteKey bool
	var usage error
	switch command {
	case "init":
		usage = plain("usage: privacy init [--key-file -]; nothing was changed")
		flags.StringVar(&keyFile, "key-file", "", "")
	case "rotate":
		usage = plain("usage: privacy rotate --confirm-new-names [--key-lost] [--key-file -]; nothing was changed")
		flags.StringVar(&keyFile, "key-file", "", "")
		flags.BoolVar(&confirmed, "confirm-new-names", false, "")
		flags.BoolVar(&keyLost, "key-lost", false, "")
	case "disable":
		usage = plain("usage: privacy disable --confirm-clear-names [--key-lost] [--delete-key]; nothing was changed")
		flags.BoolVar(&confirmed, "confirm-clear-names", false, "")
		flags.BoolVar(&keyLost, "key-lost", false, "")
		flags.BoolVar(&deleteKey, "delete-key", false, "")
	case "export":
		usage = plain("usage: privacy export --out FILE, or --out - for a pipe; nothing was written")
		flags.StringVar(&out, "out", "", "")
	case "status":
		usage = plain("usage: privacy status")
	case "lookup":
		usage = plain("usage: privacy lookup --names FILE|- [h1:...]; nothing was written")
		flags.StringVar(&names, "names", "", "")
	default:
		return plain("usage: privacy init, privacy rotate, privacy export, privacy status, privacy disable or privacy lookup; --help after one of them says more")
	}
	err := flags.Parse(args)
	readKey := false
	flags.Visit(func(f *flag.Flag) { readKey = readKey || f.Name == "key-file" })
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stderr, privacyUsage)
		return err
	case err != nil || command != "lookup" && flags.NArg() != 0 || command == "export" && out == "" || command == "lookup" && names == "":
		return usage
	case readKey && keyFile != "-": // also when it is empty, as an unset variable of a shell
		return plain("--key-file can only be -: the key is read from standard input; nothing was changed")
	}
	switch command {
	case "rotate":
		return privacyRotate(ctx, confirmed, keyLost, readKey, stdin, stdout, stderr, getenv)
	case "export":
		return privacyExport(ctx, out, stdout, stderr, getenv)
	case "status":
		return privacyShow(ctx, stdout, getenv)
	case "disable":
		return privacyDisable(ctx, confirmed, keyLost, deleteKey, stdout, stderr, getenv)
	case "lookup":
		return privacyLookup(ctx, names, flags.Args(), stdin, stdout, stderr, getenv)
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
		mark = identity.Mark{}
	} else if _, err := placeOf(src); err != nil && !errors.Is(err, credential.ErrVaultNames) {
		// No command can use that file; the way on says whether the state
		// directory still has the key.
		return withWay(keyNotSetUp(err), wayOn(getenv, mark.KeyID))
	} else if rotationBegun(getenv, mark.KeyID) {
		return plain("the change of the hostname key was begun and not finished: run privacy rotate again to finish it, or privacy disable to go on without this mode; nothing was changed")
	}
	var waiting credential.Secret
	if elsewhere {
		if waiting, _, err = keyIn(defaultFiles(getenv)); err != nil && !errors.Is(err, credential.ErrVaultNames) {
			return keyNotSetUp(err)
		}
	}
	key, err := setUpKey(ctx, src, mark.KeyID, wayOn(getenv, mark.KeyID), given, waiting)
	if err != nil {
		return keyNotSetUp(err)
	}
	if _, err := identity.SetMark(dir, key.ID(), time.Now()); err != nil {
		return because("the key is stored, but metadata-only mode is not set up: do not start the service before this command has worked. Run it again", err)
	}
	fmt.Fprint(stdout, setUpText(key.ID(), elsewhere))
	return nil
}

// enrolledFiles returns the credential file that the settings name, or else the one
// in the state directory, when this host is enrolled. It is asked before the lock,
// so that no lock file is left where no collector is.
func enrolledFiles(getenv func(string) string) (src credential.FileSource, elsewhere bool, err error) {
	if enrolled, err := identity.Exists(stateDir(getenv)); err != nil {
		return src, false, because("the state directory could not be read: run the command as root or as the user of the service, or check MEISCOPE_STATE_DIR; nothing was changed", err)
	} else if !enrolled {
		return src, false, plain("this collector is not enrolled: run enrol first; nothing was changed")
	}
	if src, elsewhere, err = credentialFiles(getenv); err != nil {
		return src, false, because("set both "+envCredentialFile+" and "+envCredentialKey+", or neither; nothing was changed", err)
	}
	return src, elsewhere, nil
}

// givenKey reads the key from standard input when read is true.
func givenKey(read bool, stdin io.Reader, stderr io.Writer) (key privacy.Key, err error) {
	if !read {
		return key, nil
	}
	text, err := readValue(stdin, stderr, "hostname key")
	if err != nil {
		return key, because("the hostname key could not be read from standard input; nothing was changed", err)
	}
	if key, err = privacy.ParseKey(text); err != nil {
		return key, because("nothing was changed", err)
	}
	return key, nil
}

// setupIn returns the mark in dir. The caller holds the lock of lockSetup: until
// then another command could change it, and the identity too.
func setupIn(dir string) (mark identity.Mark, marked bool, err error) {
	if _, err := identity.Inspect(dir); err != nil {
		return mark, false, because("the identity in the state directory cannot be used; nothing was changed", err)
	}
	if mark, marked, err = identity.ReadMark(dir); err != nil {
		return mark, false, because("put the files of the identity back from your backup, or enrol this collector again; nothing was changed", err)
	}
	return mark, marked, nil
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
func setUpKey(ctx context.Context, src credential.FileSource, markID string, way error, given privacy.Key, waiting credential.Secret) (key privacy.Key, err error) {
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
		key, err = chooseKey(markID, way, stored, given, waiting)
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
// no key is made and no other one is taken: every host would get a new name. The
// refusal then ends with way (wayOn).
func chooseKey(markID string, way error, stored credential.Secret, given privacy.Key, waiting credential.Secret) (privacy.Key, error) {
	key := given
	if stored.Empty() && !given.Valid() {
		stored = waiting
	}
	if !stored.Empty() {
		var err error
		if key, err = privacy.ParseKey(stored.Reveal()); err != nil {
			if markID == "" {
				return privacy.Key{}, because("credential "+credential.RefHostnameKey+" in the credential file is damaged. Put the credential file and its key file back from your backup, or run privacy disable, which removes the damaged key, and then this command again", err)
			}
			return privacy.Key{}, because("credential "+credential.RefHostnameKey+" in the credential file is damaged. Put the credential file and its key file back from your backup"+way.Error(), err)
		}
		if given.Valid() && given.ID() != key.ID() {
			return privacy.Key{}, credential.ErrOtherHostnameKey
		}
	}
	switch {
	case markID != "" && !key.Valid():
		return privacy.Key{}, withWay(plain("this collector is set up for metadata-only mode, but its key is gone: put the credential file and its key file back from your backup, or give the key with --key-file -"), way)
	case markID != "" && key.ID() != markID:
		return privacy.Key{}, withWay(plain("this is not the hostname key that this collector was set up with: put the right one back from your backup"), way)
	case !key.Valid():
		return privacy.NewKey(), nil
	}
	return key, nil
}

// keyNotSetUp is the error for a key that was not stored, or perhaps not for good.
func keyNotSetUp(err error) error {
	if errors.Is(err, fsutil.ErrNotSynced) {
		return because("the key is stored, but a power loss can still remove it, and metadata-only mode is not set up. Do not start the service before this command has worked. Run it again", err)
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

// keyFilesText says where the hostname key is, without a path.
func keyFilesText(elsewhere bool) string {
	if elsewhere {
		return "the files named by " + envCredentialFile + " and " + envCredentialKey
	}
	return credential.DefaultFile + " and " + credential.DefaultKeyFile + " in the state directory"
}

func setUpText(keyID string, elsewhere bool) string {
	note := "   If the service has the settings " + envCredentialFile + " and " + envCredentialKey + ",\n" +
		"   it looks for the key elsewhere and will not start to collect.\n"
	if elsewhere {
		note = ""
	}
	return "This collector is set up for metadata-only mode.\n" +
		"Key id: " + keyID + " (the same on every collector that has the same key)\n\n" +
		"Do this now, before you start the service:\n" +
		"1. Back up the key: " + keyFilesText(elsewhere) + ", both together.\n" +
		"   Meiscope does not have the key and cannot restore it. With a new key every host\n" +
		"   gets a new name.\n" + note +
		"2. Add this line to the settings of the service (collector.env):\n" +
		"   " + envPrivacyMode + "=" + modeMetadataOnly + "\n" +
		"3. Start the service.\n\n" +
		"Your other collectors need the same key: privacy export writes it for them.\n" +
		"Certificates are still sent as they are, with the names in them.\n"
}

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/statedir"
)

// privacyExport writes the hostname key for the other collectors of the customer to
// the file out, or with "-" to standard output. It changes nothing that the
// collector has, and works beside the service.
func privacyExport(ctx context.Context, out string, stdout, stderr io.Writer, getenv func(string) string) error {
	if out == "-" {
		if err := mayTakeKey(stdout); err != nil {
			return err
		}
	}
	src, elsewhere, err := enrolledFiles(getenv)
	if err != nil {
		return err
	}
	var file *keyDir
	if out != "-" {
		if file, err = openKeyDir(out, stateDir(getenv)); err != nil {
			return because("the hostname key was not written", err)
		}
		defer func() { _ = file.close() }()
	}
	// Until the key is written, so that no change of the key comes in between.
	lock, err := lockToRead(ctx, stateDir(getenv))
	if err != nil {
		return err
	}
	defer giveBack(lock)
	key, err := keyInUse(src, elsewhere, getenv)
	if err != nil {
		return err
	}
	if file == nil {
		if _, err := io.WriteString(stdout, key.Text()+"\n"); err != nil {
			return because("the hostname key was not written to standard output, or only a part of it", err)
		}
		fmt.Fprint(stderr, exportedText(key.ID(), false))
		return nil
	}
	// Two exports to one name would each remove the temporary file of the other.
	alone, err := lockIn(ctx, stateDir(getenv), statedir.CredentialsLock, statedir.Exclusive)
	if errors.Is(err, statedir.ErrLocked) {
		return plain("another command uses the credential files now, or writes the hostname key: run this command again later; nothing was written")
	}
	if err != nil {
		return because("a lock in the state directory cannot be taken; nothing was written", err)
	}
	defer giveBack(alone)
	switch err := file.write(key.Text() + "\n"); {
	case errors.Is(err, errKeyLeft) && file.linked:
		return because("the hostname key was written, key id "+key.ID()+", but not everything is in order", err)
	case errors.Is(err, fsutil.ErrNotSynced):
		return because("the hostname key was written, key id "+key.ID()+", but a power loss can still remove the file: look at it again before you rely on it", err)
	case err != nil:
		return because("the hostname key was not written", err)
	}
	fmt.Fprint(stdout, exportedText(key.ID(), true))
	return nil
}

// mayTakeKey refuses standard output where the key could be seen: on a terminal, in
// a file that the shell made with rights for others, and in a socket, which can be
// that of the system log. Behind a pipe it cannot look: docker, ssh and PowerShell
// give a pipe also when a terminal or a file is at its end.
func mayTakeKey(stdout io.Writer) error {
	f, ok := stdout.(*os.File)
	if !ok {
		return nil
	}
	st, err := f.Stat()
	if err != nil {
		return because("standard output cannot be used; nothing was written", err)
	}
	if onScreen(f) {
		return plain("the hostname key is not shown on a terminal: use --out FILE, or --out - with a pipe into the command of your vault; nothing was written")
	}
	switch {
	case st.Mode().IsRegular():
		return plain("standard output is a file that others may be able to read: use --out FILE, which makes a file for you alone, or --out - with a pipe; nothing was written")
	case st.Mode()&os.ModeSocket != 0:
		return plain("standard output is a socket, which can lead to the system log: use --out FILE, or --out - with a pipe; nothing was written")
	}
	return nil
}

// lockToRead takes statedir.PrivacyLock beside every process that collects. While a
// command has it alone, the setup is half of one and half of another.
func lockToRead(ctx context.Context, dir string) (*statedir.Lock, error) {
	l, err := lockIn(ctx, dir, statedir.PrivacyLock, statedir.Shared)
	if errors.Is(err, statedir.ErrLocked) {
		return nil, plain("another command is changing the setup of this collector now: run this command again later")
	}
	if err != nil {
		return nil, because("the lock of the state directory cannot be taken", err)
	}
	return l, nil
}

func lockIn(ctx context.Context, dir, name string, mode statedir.Mode) (*statedir.Lock, error) {
	d, err := statedir.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	return d.Lock(ctx, name, mode, setupWait)
}

// keyInUse returns the key in the file that the service uses, src, when it is the
// one of the mark. The previous key is never returned: names are not sent with it.
func keyInUse(src credential.FileSource, elsewhere bool, getenv func(string) string) (key privacy.Key, err error) {
	mark, marked, err := setupIn(stateDir(getenv))
	if err != nil {
		return key, err
	}
	used, err := placeOf(src)
	if err != nil && !errors.Is(err, credential.ErrVaultNames) {
		return key, because("a credential file cannot be read; nothing was written", err)
	}
	if !marked {
		if err := keyWithoutMark(getenv); errors.Is(err, errSetupNotFinished) {
			return key, plain("the setup of metadata-only mode was begun and not finished: run privacy init again first; nothing was written")
		} else if err != nil {
			return key, because("a credential file cannot be read; nothing was written", errors.Unwrap(err))
		}
		return key, plain("this collector has no hostname key: metadata-only mode is not set up here; nothing was written")
	}
	if rotationBegun(getenv, mark.KeyID) {
		return key, plain("the change of the hostname key was begun and not finished: run privacy rotate again first; nothing was written")
	}
	if used.key.Valid() && used.key.ID() == mark.KeyID {
		return used.key, nil
	}
	if elsewhere && !used.stored {
		if other, _ := placeOf(defaultFiles(getenv)); other.key.Valid() && other.key.ID() == mark.KeyID {
			return key, plain("the hostname key is in the state directory, and not in the credential file that the settings name: run privacy init with the same settings first, which puts it there; nothing was written")
		}
	}
	return key, plain("the hostname key that this collector was set up with is not here. If the settings of the service name another credential file, run the command with the same settings. If a backup has the key, put it back; nothing was written")
}

func exportedText(keyID string, file bool) string {
	powerShell := "   PowerShell has no <. There: Get-Content FILE | meiscope-collector privacy ...\n"
	give, from, last := "with the settings of that service", " < FILE", "Delete the file here and there. A disk, a snapshot or a backup can keep a copy.\n"
	if !file {
		give, from, powerShell, last = "with the key from your vault on standard input", "", "", "Delete every file with the key that was made on the way.\n"
	}
	head, seen := "The hostname key was written.\n", ""
	if !file {
		head = "The hostname key was sent to standard output.\n"
		seen = "Look at what is at the end of the pipe: this command cannot see if the command behind the pipe made a file or refused to, for example because the file exists already.\n\n"
	}
	return head + seen +
		"Key id: " + keyID + " (the same on every collector that has the same key)\n\n" +
		"Whoever has the key can find out host names from their hashes.\n" +
		"1. Move it through your vault to the other collectors.\n" +
		"2. Stop the service there and run, " + give + ",\n" +
		"   privacy init --key-file -" + from + "\n" +
		"   or, if that collector had another key until now,\n" +
		"   privacy rotate --confirm-new-names --key-file -" + from + "\n" + powerShell +
		"3. Compare the key id that the command prints there.\n" +
		"4. " + last
}

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/uvamai/meiscope-collector/internal/adapter"
	"github.com/uvamai/meiscope-collector/internal/adapter/azure"
	"github.com/uvamai/meiscope-collector/internal/adapter/osquery"
	"github.com/uvamai/meiscope-collector/internal/buffer"
	"github.com/uvamai/meiscope-collector/internal/credential"
	"github.com/uvamai/meiscope-collector/internal/ct"
	"github.com/uvamai/meiscope-collector/internal/egress"
	"github.com/uvamai/meiscope-collector/internal/enrol"
	"github.com/uvamai/meiscope-collector/internal/fsutil"
	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/identity"
	"github.com/uvamai/meiscope-collector/internal/platform"
	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/receiver"
	"github.com/uvamai/meiscope-collector/internal/redirect"
	"github.com/uvamai/meiscope-collector/internal/runner"
	"github.com/uvamai/meiscope-collector/internal/scanstate"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/internal/search"
	"github.com/uvamai/meiscope-collector/internal/statedir"
	"github.com/uvamai/meiscope-collector/internal/submit"
	"github.com/uvamai/meiscope-collector/internal/vault"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// logMode is the mode in which this process writes its log and its last error.
type logMode struct {
	policy atomic.Pointer[privacy.Policy]
}

func newLogMode(getenv func(string) string) *logMode {
	m := &logMode{}
	m.set(modeBeforeCollecting(getenv))
	return m
}

// serviceLog is the log of a Windows service, which has no standard error.
type serviceLog struct{ io.Writer }

// newLog returns the logger of a command that collects, and its logMode.
func newLog(w io.Writer, cfg platform.Config, getenv func(string) string) (*slog.Logger, *logMode, error) {
	m := newLogMode(getenv)
	log, err := platform.NewLogger(w, cfg, func(next slog.Handler) slog.Handler {
		return privacy.NewLogHandler(next, m.current, errorText)
	})
	_, service := w.(serviceLog)
	if err == nil && (service || w == io.Writer(os.Stderr)) { // else it is a test, beside others
		platform.CaptureGoLog(log)
	}
	return log, m, err
}

// set says that observations are collected in mode p from now on. With the zero
// Policy nobody knows the mode, and no name is shown.
func (m *logMode) set(p privacy.Policy) {
	if m != nil {
		m.policy.Store(&p)
	}
}

func (m *logMode) current() privacy.Policy { return *m.policy.Load() }

// lastError replaces the error with which a command ends by one whose text has
// no name: it goes to the same journal as the log.
func (m *logMode) lastError(err *error) {
	if *err != nil && m.current().Epoch() != privacy.ClearEpoch {
		*err = &toldError{text: errorText(*err), noName: errorText(*err), err: *err}
	}
}

// text is the text of err for GET /status, or empty without one.
func (m *logMode) text(err error) string {
	switch {
	case err == nil:
		return ""
	case m == nil || m.current().Epoch() == privacy.ClearEpoch:
		return err.Error()
	}
	return errorText(err)
}

// toldError is an error that has a text without a name in it, noName, which is
// constant or made of ids of this program.
type toldError struct {
	text, noName string
	err          error
}

func (e *toldError) Error() string { return e.text }
func (e *toldError) Unwrap() error { return e.err }

// NoName is what errorText asks an error for. Package scope has one too.
func (e *toldError) NoName() string { return e.noName }

// tell returns err with a text for a log that must hold no name. noName is
// constant.
func tell(noName string, err error) error {
	return &toldError{text: err.Error(), noName: noName, err: err}
}

// plain is errors.New for a text that is constant and can be in every log.
func plain(text string) error { return &toldError{text: text, noName: text} }

// notShown is the text of an error of which nothing else is known.
const notShown = "the text of this error could hold a name and is not shown in metadata-only mode"

// errorText says what is known of err without a name: which of our own errors,
// of the system's or of the HTTP answers are in it.
func errorText(err error) string {
	texts := knownTexts(err, 0)
	if len(texts) == 0 {
		return notShown
	}
	return strings.Join(texts, "; ")
}

// knownTexts goes from the outside in and stops at the first error it knows.
func knownTexts(err error, depth int) []string {
	if err == nil || depth > 50 {
		return nil
	}
	if t := knownText(err); t != "" {
		return []string{t}
	}
	switch e := err.(type) { //nolint:errorlint // each error of the chain is looked at by itself
	case interface{ Unwrap() error }:
		return knownTexts(e.Unwrap(), depth+1)
	case interface{ Unwrap() []error }:
		var texts []string
		for _, one := range e.Unwrap() {
			for _, t := range knownTexts(one, depth+1) {
				if !slices.Contains(texts, t) {
					texts = append(texts, t)
				}
			}
		}
		return texts
	}
	return nil
}

func knownText(err error) string {
	switch e := err.(type) { //nolint:errorlint // as in knownTexts
	case interface{ NoName() string }:
		return e.NoName()
	case *privacy.FormError:
		return e.Error() // the name of a field and a number
	case syscall.Errno:
		return e.Error() // a text of the system
	case interface{ HTTPStatus() int }:
		return fmt.Sprintf("the answer was HTTP %d", e.HTTPStatus())
	case *net.DNSError:
		switch {
		case e.IsNotFound:
			return "a name does not exist in the DNS"
		case e.IsTimeout:
			return "the DNS did not answer in time"
		}
		return "a name could not be looked up in the DNS"
	case x509.UnknownAuthorityError:
		return "the certificate of the server is from a CA that is not trusted"
	case x509.HostnameError:
		return "the certificate of the server is for another name"
	case x509.CertificateInvalidError:
		if e.Reason == x509.Expired {
			return "the certificate of the server has expired or is not valid yet"
		}
		return "the certificate of the server is not valid"
	case tls.AlertError:
		return e.Error() // a text of crypto/tls
	case tls.RecordHeaderError:
		return "the server does not speak TLS"
	}
	for _, k := range knownErrors {
		if err == k.err { //nolint:errorlint // as in knownTexts
			if k.text == "" {
				return k.err.Error()
			}
			return k.text
		}
	}
	return ""
}

// knownErrors are errors with a constant text. TestKnownErrorsAreComplete fails
// for one of ours that is missing. text replaces one that says too little by
// itself.
var knownErrors = []struct {
	err  error
	text string
}{
	{err: context.Canceled},
	{err: context.DeadlineExceeded},
	{err: os.ErrDeadlineExceeded},
	{err: http.ErrHandlerTimeout},
	{err: http.ErrServerClosed},
	{err: net.ErrClosed},
	{io.EOF, "the connection or file ended too early"},
	{io.ErrUnexpectedEOF, "the connection or file ended too early"},
	{fs.ErrNotExist, "a file or directory does not exist"},
	{fs.ErrExist, "a file or directory is there already"},
	{fs.ErrPermission, "this user may not read or change a file or directory"},
	{fs.ErrInvalid, "a file name or argument is not valid"},
	{err: fs.ErrClosed},
	{err: errors.ErrUnsupported},

	{err: adapter.ErrOtherEpoch},
	{err: adapter.ErrTooManyPages},
	{err: adapter.ErrSecretInSettings},
	{err: azure.ErrAuth},
	{err: osquery.ErrFleetAPI},
	{err: buffer.ErrFull},
	{err: buffer.ErrOtherOwner},
	{err: buffer.ErrOtherMode},
	{err: buffer.ErrDiscard},
	{err: buffer.ErrClearWaits},
	{err: buffer.ErrDiskLow},
	{err: buffer.ErrNoRoom},
	{err: credential.ErrNoFile},
	{err: credential.ErrNoKeyFile},
	{err: credential.ErrKeyFile},
	{err: credential.ErrOtherKeyFile},
	{err: credential.ErrFileDamaged},
	{err: credential.ErrFileContent},
	{err: credential.ErrNotBegun},
	{err: credential.ErrIdentityPermissions},
	{err: credential.ErrVaultNames},
	{err: credential.ErrNotFound},
	{err: credential.ErrReserved},
	{err: credential.ErrOtherHostnameKey},
	{err: ct.ErrNoEpoch},
	{err: ct.ErrOtherEpoch},
	{err: ct.ErrKeyOverHTTP},
	{err: egress.ErrProxyUserinfo},
	{err: egress.ErrNoPinnedCA},
	{err: enrol.ErrExpired},
	{err: enrol.ErrRenewedValidity},
	{err: enrol.ErrTokenRefused},
	{err: enrol.ErrNameTaken},
	{err: enrol.ErrEnrolmentRefused},
	{err: enrol.ErrRedirected},
	{fsutil.ErrUnsupported, "a file was written by another version of the collector"},
	{fsutil.ErrDamaged, "a file is damaged"},
	{err: fsutil.ErrNotFlushed},
	{err: fsutil.ErrNotSynced},
	{fsutil.ErrTooLarge, "a state file is larger than allowed"},
	{fsutil.ErrNotRegular, "a state file is a link or not a plain file"},
	{fsutil.ErrDirNotPrivate, "the state directory can be changed by other users"},
	{err: identity.ErrMark},
	{err: identity.ErrNotPutBack},
	{err: identity.ErrOtherMark},
	{err: identity.ErrRenewalDamaged},
	{err: identity.ErrRenewalDeleted},
	{err: identity.ErrRenewalUndecided},
	{err: identity.ErrScopeKeysChanged},
	{err: privacy.ErrNoPolicy},
	{err: privacy.ErrNoKey},
	{err: privacy.ErrKeyForm},
	{err: privacy.ErrWeakKey},
	{err: receiver.ErrBadListenAddr},
	{err: receiver.ErrSpoolFull},
	{err: redirect.ErrRefused},
	{err: runner.ErrCanaryFailed},
	{err: runner.ErrPaused},
	{err: runner.ErrOutsideScope},
	{err: runner.ErrOutsideTime},
	{err: scope.ErrUnsigned},
	{err: scope.ErrBadSignature},
	{err: scope.ErrExpired},
	{err: scope.ErrNotYetValid},
	{err: scope.ErrInvalid},
	{err: scope.ErrUnknownKey},
	{err: scope.ErrReplayed},
	{statedir.ErrRefused, "a file or directory of the collector has an owner, rights or a form that are not accepted"},
	{statedir.ErrTooLarge, "a file of the collector is too large"},
	{statedir.ErrHandOver, "a file cannot be handed to the owner of its directory"},
	{statedir.ErrLocked, "a file of the collector is in use by another process"},
	{statedir.ErrOrder, "a lock was asked for in the wrong order"},
	{err: submit.ErrWithheld},
	{err: submit.ErrPrivateKeyMaterial},
	{err: submit.ErrBadOrigin},
	{err: submit.ErrScanStateInvalid},
	{err: submit.ErrHealthTooLarge},
	{err: health.ErrInvalid},
	{err: scanstate.ErrNotSaved},
	{err: runner.ErrNoSearchDialer},
	{err: search.ErrDamaged},
	{err: search.ErrIntervalNotPassed},
	{err: search.ErrMissing},
	{err: search.ErrSearchRunning},
	{err: search.ErrStoppedUntilContinued},
	{err: search.ErrUnguarded},
	{err: vault.ErrNoReader},
	{err: vault.ErrSetup},
	{err: vault.ErrNoAccess},
	{err: vault.ErrBoth},
	{err: vault.ErrOtherUse},
	{err: vault.ErrNoRights},
	{err: vault.ErrSignInWait},
	{err: probe.ErrInvalidHost},
	{err: probe.ErrCIDR},
	{err: probe.ErrRange},
	{err: probe.ErrInvalidPort},
	{err: probe.ErrForbiddenTarget},
	{err: probe.ErrDenied},
	{err: probe.ErrNotInternalAllowed},
	{err: probe.ErrInvalidTimeout},
	{err: probe.ErrInvalidSTARTTLS},
	{err: probe.ErrDialGuard},
	{err: probe.ErrBudgetExhausted},
	{err: probe.ErrNotAllowed},
	{err: probe.ErrSTARTTLSNotOffered},
	{err: probe.ErrSTARTTLSRefused},
	{err: probe.ErrPreTLSInjection},
}

package credential

import (
	"context"
	"errors"
	"slices"
)

// Names of the collector's own secrets. They are not credentials for a
// request to anybody, so the general source refuses them; the part that owns
// one reads it with Own.
const (
	RefHostnameKey         = "hostname_key"
	RefHostnameKeyPrevious = "hostname_key_previous"
	RefBufferKey           = "buffer_key"
	RefVaultSecretID       = "vault_secret_id"     //nolint:gosec // a name, not a value
	RefVaultClientSecret   = "vault_client_secret" //nolint:gosec // a name, not a value
	RefSignInMarkKey       = "signin_mark_key"
)

var reserved = []string{
	RefHostnameKey, RefHostnameKeyPrevious, RefBufferKey,
	RefVaultSecretID, RefVaultClientSecret, RefSignInMarkKey,
}

// Reserved reports whether ref names one of the collector's own secrets.
func Reserved(ref string) bool { return slices.Contains(reserved, ref) }

// ValidRef reports whether ref can name a credential.
func ValidRef(ref string) bool { return refPattern.MatchString(ref) }

// ErrReserved is returned when a request asks for one of the collector's own
// secrets as if it were a credential.
var ErrReserved = errors.New("this name is reserved for the collector's own secrets")

// The parts of the collector that ask for credentials, see For.
const (
	UserProxy    = "proxy"
	UserCT       = "ct"
	UserADCS     = "adcs"
	UserReceiver = "receiver"
	userAdapter  = "adapter:"
)

// UserAdapter is the user name of the adapter instance name.
func UserAdapter(name string) string { return userAdapter + name }

// For returns src for the part of the collector named user. A source that
// ties a credential to one part checks it; any other source is returned as
// it is.
func For(src Source, user string) Source {
	if s, ok := src.(interface{ For(user string) Source }); ok {
		return s.For(user)
	}
	return src
}

// Own reads one of the collector's own secrets, which a general source
// refuses in Get.
func Own(ctx context.Context, src Source, ref string) (Secret, error) {
	if s, ok := src.(interface {
		Own(ctx context.Context, ref string) (Secret, error)
	}); ok {
		return s.Own(ctx, ref)
	}
	return src.Get(ctx, ref)
}

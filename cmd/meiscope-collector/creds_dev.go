//go:build devcredentials

package main

import "github.com/uvamai/meiscope-collector/internal/credential"

// Development builds (-tags devcredentials) may read credentials from
// MEISCOPE_DEV_CREDENTIAL_<REF> when no credential file is configured.

func devCredentialGuard() error { return nil }

func defaultCredentialSource(getenv func(string) string) (credential.Source, error) {
	src, ok, err := fileSource(getenv)
	if err != nil {
		return nil, err
	}
	if ok {
		return withVault(getenv, &src, nil), nil
	}
	return withVault(getenv, nil, credential.EnvSource{Getenv: getenv}), nil
}

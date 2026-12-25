# meiscope-collector, next version

This file is renamed to the version at its release.

## What you need to change

- **Check the two credential settings before you upgrade.** With only one of
  `MEISCOPE_CREDENTIAL_FILE` and `MEISCOPE_CREDENTIAL_KEY_FILE` set, the
  service no longer starts, also when no credential is in use: set both or
  neither. With both set and nothing stored yet, the service starts, but Cert
  Spotter is no longer asked; certificate transparency goes on with crt.sh
  only. Store a credential with `credential set`, or remove both settings.

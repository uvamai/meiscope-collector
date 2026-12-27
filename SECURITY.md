# Security policy

The collector runs inside customer networks, so we treat its security as the
product's first requirement.

## Reporting a vulnerability

Please **do not open a public issue.** Report privately through GitHub's
private vulnerability reporting: the **Security** tab of
`github.com/uvamai/meiscope-collector`, then **Report a vulnerability**, or
email security@meiscope.cloud.

Include the affected version (`meiscope-collector version`), the platform,
and steps to reproduce. We acknowledge reports within 3 business days and
agree a disclosure date with you; credit is given unless you ask otherwise.

## Supported versions

Pre-release (0.x): only the latest release receives fixes.

## Verifying releases

Release artefacts are signed with cosign keyless (Sigstore, GitHub OIDC) and
come with a CycloneDX SBOM and a GitHub build provenance attestation:

```sh
cosign verify-blob \
  --bundle meiscope-collector_linux_amd64.sigstore.json \
  --certificate-identity-regexp '^https://github.com/uvamai/meiscope-collector/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  meiscope-collector_linux_amd64

gh attestation verify meiscope-collector_linux_amd64 --repo uvamai/meiscope-collector
```

A release has a Windows file only when it is Authenticode-signed. Signing is not
set up yet, so no release has one. The releases v0.2.0, v0.3.0-rc1 and v0.4.0
were published with a Windows program that was not signed. It was removed from
them on 27 December 2026; their checksum files still list it. If you downloaded
it, do not use it and delete it.

## Design commitments

- Outbound-only connections; mutually authenticated TLS to the core.
  Release builds send observations to the core only with the collector
  certificate, over the connection pinned at enrolment: on a host with no
  identity they refuse to submit, and a state directory that cannot be read
  is an error, never "not enrolled". Submitting without an identity exists
  only in development builds (`-tags devcredentials`).
- Private keys never leave the host. Credentials come from the collector's
  age-encrypted credential file. The collector does not write them to disk in
  clear text, to logs or to observations. The key of the collector's own
  certificate, and the key that opens the encrypted file, are separate files
  on the same host that only the collector and root can read. Encryption
  therefore protects a copied credential file, not a host that is taken over.
- Probes never authenticate to a target.
- Adapters read data from systems the customer already runs; they never scan
  networks or connect to arbitrary hosts. Observations carry public
  certificate data, where it was found (including the Windows user ID for a
  user's own store), file details (path, size, modification time, owner,
  mode, SHA-256), and whether a private key is present. For Entra ID they
  can carry the ID and expiry date of an app password. They never carry
  private keys, passwords or key-alias secrets. Keystore containers (.p12,
  .pfx, .jks, .kdb) are reported as `keystore_not_parsed` and never opened;
  the collector never guesses, defaults or brute-forces a password.
- The environment-variable credential source exists only in development
  builds (`-tags devcredentials`); release builds refuse to start when
  `MEISCOPE_DEV_CREDENTIAL_*` is set.
- The optional log-push receiver is off by default, binds only to loopback or
  a configured private address, requires a bearer token, limits requests to
  1 MiB and a rate, and treats pushed content as untrusted data (see
  docs/install.md). It expects a customer-controlled TLS terminator in front.
- The local buffer for adapter observations, when switched on, is encrypted
  (AES-256-GCM) and limited in size. Observations that wait there for the
  core expire after 72 hours; observations of a kind the core has switched
  off are kept until its switch is on.

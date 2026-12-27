# Reading the source

This page says which promise each part of the source keeps, and which test
proves it, so a reader can check the collector before they run it. To verify
a downloaded release, run the commands in
[SECURITY.md](../SECURITY.md#verifying-releases): they check the release's
signature and provenance against this repository.

## pkg/probe

A probe opens one connection. Where the protocol needs it (mail, LDAP, RDP,
databases), it first sends only the request to start TLS, with no user name or
password. It stops the TLS handshake as soon as the server's Certificate
message arrives, before any client certificate, Finished message or
application data is sent. `TestProbeVerifiedChain` checks that a
test server sees no client certificate and no data, and that its handshake
does not complete; `TestProbeRSAKeyExchangeSendsNoSecret` checks on the wire,
for TLS 1.0 and TLS 1.2 servers with RSA key exchange, that only a ClientHello
and an alert leave the client.

## internal/identity

The collector's private key is generated on the host and never leaves it:
of the key, only a certificate signing request (CSR) with the public key is
sent to the core, and it asks for nothing. `TestCSRAsksForNothing` checks that
the CSR carries no subject names, extensions or private key. The core's CA
bundle and the scope-signing keys are pinned at enrolment;
`TestTransportTrustsOnlyThePinnedCA` checks that the transport refuses a core
whose certificate is not from the pinned CA, and
`TestReplaceKeepsScopeKeysPinned` proves a renewal cannot add or replace a
scope-signing key. A renewal, over that pinned connection, can bring a new CA
bundle.

## internal/credential

Credentials are read from an age-encrypted file on the host and are never
written to logs or observations. `TestFileSourceRoundTrip` checks that the
file on disk does not hold the value or its name in clear text, and
`TestSecretNeverPrintsWhereverItIsHeld` and
`TestSecretNeverLeaksFromFileSourceErrors` check that a value does not show
when it is printed, logged, written as JSON or part of an error, and not in
the error for a wrong key file. The development-only
environment source is compiled only with the `devcredentials` build tag, so
release builds do not contain it: `TestReleaseBuildRefusesDevCredentials`
(`cmd/meiscope-collector/release_test.go`) builds the collector without the
tag and checks that it refuses to start when such a variable is set.

## internal/scope

A scope is verified against the pinned scope-signing keys (from enrolment, or
from the operator's file on a host that is not enrolled) before anything in it
is probed. `TestKeyringRotation` checks a scope is accepted
only under a pinned key id, and `TestVerifyRefuses` checks that unsigned,
wrongly-signed, tampered and expired scopes are refused.

## Reporting a problem

To report a security problem, follow
[SECURITY.md](../SECURITY.md#reporting-a-vulnerability).

# Reading the source

This page says which promise each part of the source keeps, and which test
proves it, so a reader can check the collector before they run it. To verify
a downloaded release, run the commands in
[SECURITY.md](../SECURITY.md#verifying-releases): they check the release's
signature and provenance against this repository.

## pkg/probe

A probe makes one TLS connection and stops its handshake as soon as the
server's Certificate message arrives, before any client certificate, Finished
message or application data is sent. `TestProbeVerifiedChain` checks that a
test server sees no client certificate and no data, and that its handshake
does not complete; `TestProbeRSAKeyExchangeSendsNoSecret` checks on the wire
that only a ClientHello and an alert leave the client.

## internal/identity

The collector's private key is generated on the host and never leaves it:
only a certificate signing request (CSR) is sent to the core, and it asks
for nothing. `TestCSRAsksForNothing` checks that the CSR carries no subject
names, extensions or private key. The core's CA bundle and the scope-signing
keys are pinned at enrolment; `TestTransportTrustsOnlyThePinnedCA` proves the
transport trusts only the pinned CA, and `TestReplaceKeepsScopeKeysPinned`
proves a renewal cannot add or replace a scope-signing key.

## internal/credential

Credentials are read from an age-encrypted file on the host and are never
written to logs or observations. `TestFileSourceRoundTrip` checks that the
file on disk does not hold the value or its name in clear text, and
`TestSecretNeverPrintsWhereverItIsHeld` and
`TestSecretNeverLeaksFromFileSourceErrors` check that a value cannot leak
through printing, logging, JSON or error text. The development-only
environment source is compiled only with the `devcredentials` build tag, so
release builds do not contain it; no test names this yet.

## internal/scope

A scope is verified against the scope-signing keys pinned at enrolment before
anything in it is probed. `TestKeyringRotation` checks a scope is accepted
only under a pinned key id, and `TestVerifyRefuses` checks that unsigned,
wrongly-signed, tampered and expired scopes are refused.

## Reporting a problem

To report a security problem, follow
[SECURITY.md](../SECURITY.md#reporting-a-vulnerability).

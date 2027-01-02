# meiscope-collector

The collector for Meiscope, a certificate lifecycle management
product. The collector runs inside your network, finds TLS certificates and
reports them to the Meiscope core. It connects **outbound only**: nothing
needs to reach into your network.

Licence: [Meiscope Collector Licence](LICENSE); versions up to 0.4.0 are under
Apache-2.0. The source code is public so that you can read and verify
exactly what runs in your network; release binaries are built by the public
pipeline in `.github/workflows` and signed (cosign keyless, SBOM, provenance).

In short: this licence lets you read the source code to understand it and check
its security; run the official signed releases, unchanged, in your own networks
and those you are authorised to manage, to use or evaluate the Meiscope service;
and build from source only to check that a build matches an official release or
to test its security, never for production. It does not let you distribute the
collector, change it or run a changed version, use it in another product or
service, or remove, bypass or falsify its signatures, integrity checks, scan limits
or identification. The full list, and the rights for security research, are in
LICENSE. This summary is not the licence; the text in LICENSE applies.

See [docs/review.md](docs/review.md) for how to read the source and verify a release.

> **Status: pre-release.** `enrol` enrols with the core (key generated on
> this host, client certificate for mTLS, pinned CA and scope-signing keys;
> see [docs/install.md](docs/install.md#enrolment)); `ct-poll` /
> `ct-baseline` read public Certificate Transparency data for your owned
> domains ([docs/ct.md](docs/ct.md)). Once enrolled, `run` is one process
> that talks to the core over mTLS only: it renews its certificate, fetches
> and verifies the signed scopes, polls CT for the owned domains and
> reports its state on `GET /status`
> ([docs/install.md](docs/install.md#running-an-enrolled-collector)).
> It probes exactly the signed scopes it holds, under the same ScanPolicy as
> a scope file; a collector that is not enrolled can still probe a signed
> scope from a file as a dry run ([docs/probe.md](docs/probe.md)). Release
> packages send observations to the core only from an enrolled host.

## What the collector sends, and what it never sends

| | |
|---|---|
| **Sends** (to the core, over mutually authenticated TLS, outbound on TCP 8443 to `collector.meiscope.cloud` for Meiscope's service, see [docs/install.md](docs/install.md#network)) | The **public** certificates a server shows (DER, with chain); where they were seen (host, port, SNI; for certificate files the path and file details, if you switch that on); the time and result of each check; the TLS version, cipher and protocol; entries from public Certificate Transparency logs. If you switch it on: certificates in operating-system certificate stores, as osquery reports them, with the store name and, for a user's own store on Windows, the user ID (SID); for certificate and keystore files, the path and file details (size, modification time, owner, mode, SHA-256), not what is inside. If you switch it on: certificates that Azure, Entra ID and Microsoft Defender hold, with resource and device names, where a certificate is bound, and the ID and expiry date of Entra app passwords, never the passwords. For both, whether a private key is present (yes, no or unknown), never the key. Host names are readable by you and Meiscope. |
| **For enrolment and renewal** | A certificate signing request (CSR), the one-time code, the collector's name, and its operating system, architecture, package type and version. The core returns a public certificate. |
| **Never sends** | **Private keys** - they are generated on the host or platform that uses them and never leave it. One option for Azure Key Vault, off by default, reads secrets that can contain a key; the collector takes only the certificate's details from them and never stores or sends the key. **Credentials** - when a data source needs a login, the collector reads it from an encrypted file on its own host. Credentials are not written to logs or observations and are never sent to Meiscope. **Raw device configurations.** |
| **Never does** | Authenticate to a scanned target: the TLS handshake stops after the server's Certificate message. Probe outside the signed scan scope it was given. Change anything on a target or on your systems: this version only reads. |

**What Meiscope's service supports today.** Release 1 of Meiscope's service is
built and tested with three sources: network checks of the addresses you
approve, public Certificate Transparency logs, and an AD CS export you upload.
The optional sources above (certificate files, operating-system stores through
osquery, Azure, Entra ID and Microsoft Defender) are off by default, and
Meiscope supports them from Release 2. Until then, please talk to us before
you switch one on.

Scanning obeys a signed `ScanPolicy`: allow and deny lists, a rate limit per
/24, at most one connection per target:port at a time, back-off, maintenance
windows, a canary on new scopes, and a global pause.

## Quick start (development)

Requirements: Go 1.27.5 (`GOTOOLCHAIN=local`), [Task](https://taskfile.dev),
golangci-lint v2, gofumpt, nFPM. Run `task doctor` to check.

```sh
task build      # bin/linux_amd64, bin/linux_arm64, bin/windows_amd64, plus bin/meiscope-collector for this machine
task test       # unit tests (-race where cgo is available)
task lint       # go vet, golangci-lint, gofumpt
task package    # deb and rpm into dist/
bin/meiscope-collector version
```

Run it locally:

```sh
MEISCOPE_HEALTH_ADDR=127.0.0.1:8090 bin/meiscope-collector run
curl http://127.0.0.1:8090/healthz
```

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `MEISCOPE_CORE_URL` | (unset) | https base URL of the Meiscope core. Needed by `enrol`. On a host that is not enrolled, `adapter run`, `ct-poll` and `run` with a scope file refuse to submit to it; leave it unset for a dry run |
| `MEISCOPE_HEALTH_ADDR` | `127.0.0.1:8090` | listen address of `/healthz` (`0.0.0.0:8090` in the container image); `/status`, `/pause` and `/resume` on it answer loopback callers only (see [docs/install.md](docs/install.md#local-listener)) |
| `MEISCOPE_STATUS_REMOTE` | `false` | `true` lets `GET /status` answer non-loopback callers |
| `MEISCOPE_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `MEISCOPE_LOG_FORMAT` | `json` | `json` or `text` |
| `MEISCOPE_CT_*` | | Certificate Transparency poller: owned domains, logs, state; see [docs/ct.md](docs/ct.md) |
| `MEISCOPE_BUFFER_DIR`, `MEISCOPE_ADAPTER_STATE_FILE`, `MEISCOPE_PROXY_*`, `MEISCOPE_CA_BUNDLE` | | Adapters, local buffer and proxy egress; see [docs/adapters.md](docs/adapters.md) and [docs/osquery.md](docs/osquery.md) |

## API contract

`api/collector.yaml` is a byte-for-byte vendored copy of the collector
surface (`/collector/v1`, OpenAPI 3.1) of the Meiscope core, which owns it
(contract 0.10.1). The collector does not extend it; the tests submit to a
fake core that validates every request against this file. Changes inside
`/v1` are additive only. The CT poller's use of it (target kind `ct_log`,
`ct_entry`, `GET /owned-domains`) is described in [docs/ct.md](docs/ct.md).

## Install on Linux

These are the steps the Meiscope portal shows under **Collectors ▸ Add
collector**. The portal fills in the core address and the collector name, and
gives you a one-time enrolment code. The steps are for a Debian or Ubuntu
server on amd64 and the `v0.6.0` release. Run them on the server, as a user
with `sudo`. You also need `curl` and
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) v3;
with cosign v2.4, add `--new-bundle-format` to the command in step 2.

1. **Download** the package, the checksums and the package's signature:

   ```sh
   curl -fLO https://github.com/uvamai/meiscope-collector/releases/download/v0.6.0/meiscope-collector_0.6.0_amd64.deb
   curl -fLO https://github.com/uvamai/meiscope-collector/releases/download/v0.6.0/SHA256SUMS
   curl -fLO https://github.com/uvamai/meiscope-collector/releases/download/v0.6.0/meiscope-collector_0.6.0_amd64.deb.sigstore.json
   ```

2. **Check that the package is ours.** Both checks must pass: the first
   prints `OK`, the second `Verified OK`. If either fails, stop.

   ```sh
   sha256sum -c --ignore-missing SHA256SUMS
   cosign verify-blob --bundle meiscope-collector_0.6.0_amd64.deb.sigstore.json \
     --certificate-identity-regexp '^https://github.com/uvamai/meiscope-collector/\.github/workflows/release\.yml@refs/tags/v' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com \
     meiscope-collector_0.6.0_amd64.deb
   ```

3. **Install it.** This adds the collector, its systemd service and the
   Meiscope CA bundle it trusts. The service is not started yet.

   ```sh
   sudo apt install ./meiscope-collector_0.6.0_amd64.deb
   ```

4. **Set the core address and the collector name.** This writes both
   settings to `/etc/meiscope-collector/collector.env`, the collector's
   configuration (no secrets). The name must be the one you approved in the
   portal.

   ```sh
   sudo tee -a /etc/meiscope-collector/collector.env >/dev/null <<'EOF'
   MEISCOPE_CORE_URL='<core_url>'
   MEISCOPE_COLLECTOR_NAME='<collector_name>'
   EOF
   ```

5. **Enrol.** Run the command, paste the code and press Enter. The code is
   read from standard input, so it stays out of your shell history and the
   process list and is not saved in a file. It works once. The collector
   creates its private key on this server and sends only a certificate
   request, with the code, the collector name and what it was built for
   (system, architecture, package, version).

   ```sh
   sudo sh -c 'set -a; . /etc/meiscope-collector/collector.env; meiscope-collector enrol --token-file -'
   ```

6. **Start the collector.** It then shows on the portal's Collectors page.
   It probes only the explicit targets in the scopes you create there.

   ```sh
   sudo systemctl enable --now meiscope-collector
   ```

For other systems, the container image, upgrades and troubleshooting, see
[docs/install.md](docs/install.md).

## Contributing and security

Contributions: [CONTRIBUTING.md](CONTRIBUTING.md).
Security reports: [SECURITY.md](SECURITY.md).

## Working in this repository

Changes come through pull requests; see [CONTRIBUTING.md](CONTRIBUTING.md).
Run `task hooks` once in every clone to install the `pre-push` guard, which
refuses any push to `main` and any force-push.

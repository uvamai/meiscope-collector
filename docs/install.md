# Installing the collector

## Linux (deb / rpm)

Signed apt and yum repositories are not published yet. Until then, install a
package from a GitHub release after verifying its signature (see
[SECURITY.md](../SECURITY.md)):

```sh
sudo apt install ./meiscope-collector_<version>_amd64.deb      # Debian, Ubuntu
sudo dnf install ./meiscope-collector-<version>-1.x86_64.rpm   # RHEL, Fedora
```

The package installs:

| Path | Purpose |
|---|---|
| `/usr/bin/meiscope-collector` | the binary |
| `/usr/lib/systemd/system/meiscope-collector.service` | hardened systemd unit (dynamic unprivileged user) |
| `/etc/meiscope-collector/collector.env` | configuration (no secrets) |
| `/usr/share/meiscope-collector/meiscope-collector-ca.pem` | the Meiscope CA bundle (public), a copy of the one built into the binary |

```sh
sudoedit /etc/meiscope-collector/collector.env   # set MEISCOPE_CORE_URL and MEISCOPE_COLLECTOR_NAME
sudo sh -c 'set -a; . /etc/meiscope-collector/collector.env; meiscope-collector enrol --token-file -'
                                                  # paste the one-time token (release 0.4.0 shows it), then Enter
sudo systemctl enable --now meiscope-collector
```

Installing the package starts nothing. Enrol first, then start the service.
If the service was started before `enrol`, it runs without an identity (it
logs that it is not enrolled and collects nothing) and reads the identity
only when it starts: after `enrol`, run `sudo systemctl restart
meiscope-collector`. A service that is enrolled, and every other command of the
collector, must have ended before `enrol` ("Locks in the state directory"
below). `enrol` run as root gives the identity files to the
service's user when that user already owns the state directory, so the
service can read them. An upgrade of the package restarts a running
collector.

Before it uses the code, `enrol` checks that it can keep the identity: it
creates the state directory if it is missing, sets it to mode 0700, and
writes and removes one file there. If that fails (for example `enrol`
without root, or root without the capabilities to hand files to the
service's user) it stops with an error that ends in "The enrolment code was
not used": put the cause right and run it again with the same code. A state
directory of another user is only ever made more private; if its owner has
less than full access to it, `enrol` stops and says so.

### Upgrading

**Check `MEISCOPE_CORE_URL` in `/etc/meiscope-collector/collector.env`
before you upgrade.** From this release a core URL with a user name, a
password, a query string (`?…`) or a fragment (`#…`) is refused at start:
every command stops with "MEISCOPE_CORE_URL: must not carry …", and the
service restarts in a loop after the upgrade until the file is fixed. The
URL needs the scheme, the host and the port only, for example
`https://collector.meiscope.cloud:8443`; the collector authenticates with
its certificate. Remove anything else from the line, then upgrade. Nothing
else in the file changes and the collector does not need to enrol again.

### Enrolment

Enrolment runs once per collector and needs a **one-time token** from the
core (valid 24 hours, single use). The collector:

1. generates its private key **on this host**; the key never leaves it,
2. sends the token and a certificate signing request (CSR) that asks for
   nothing; the core decides the certificate (client authentication only,
   valid 30 days),
3. keeps the key and certificate together in
   `/var/lib/meiscope-collector/identity.pem` (mode 0600, directory 0700),
   and **pins** the core's CA bundle and scope-signing keys from the answer
   (`ca.pem`, `scope-keys.json`, `identity.json`, each mode 0600).

On Linux and macOS, `run` refuses to load the identity when `identity.pem`
can be read or written by group or others, when the directory, `ca.pem`,
`scope-keys.json` or `identity.json` can be written by group or others, or
when any of them is owned by a user other than the collector's user or root:
each of them decides whom the collector trusts. The error names the file and
the `chmod` to run. (Files written by older versions with mode 0644 are still
accepted; they are readable, not writable, by others.)

From then on the collector trusts only the pinned CA for the core, presents
its certificate on every call (mTLS), and renews it at two thirds of its
lifetime with a new key.

| Variable | Meaning |
|---|---|
| `MEISCOPE_CORE_URL` | the core's collector endpoint, `https://…`; for Meiscope's service `https://collector.meiscope.cloud:8443` (see "Network"). `enrol --core-url URL` gives it for the enrolment only; when both are given they must name the same core. It must not carry a user name, a password, a query string (`?…`) or a fragment (`#…`): the collector authenticates with its certificate, and a URL with any of them is refused at start |
| `MEISCOPE_CA_BUNDLE` | Optional. A PEM file of CA certificates that `enrol` trusts **instead of** the Meiscope CA bundle built into the package; `--ca-bundle PATH` wins over it. Leave it unset for Meiscope's service; set it only for another core (a lab or a self-hosted one). |
| `MEISCOPE_COLLECTOR_NAME` | The collector name approved in the portal (or `--name`), required by `enrol`: lower-case letters, digits and hyphens, at most 63 characters. |
| `MEISCOPE_STATE_DIR` | identity directory (default `/var/lib/meiscope-collector`). Read "Choosing another state directory" below before you change it |

**Choosing another state directory.** Every directory above it, up to `/`, must belong to root and be writable by
root only, not just its parent (`namei -l PATH` shows them). `enrol` does not
check this. **A user who can write to one of those directories can obtain the
collector's private key**, and with it the collector's identity at the core:
`enrol` run as root writes the identity into the directory it finds under that
name and gives the files to that directory's owner, so a user who puts a
directory of their own there can read `identity.pem`. Such a user can also put
a link there, and `enrol` run as root then creates the directory, or makes one
0700, where that user chose. Never use a place such as `/tmp/collector`.

**It must be a directory that only the collector uses, never a shared one such
as `/tmp` or `/var/lib`**: `enrol` closes it to every other user (mode 0700).
As a guard `enrol` stops, before it changes anything or uses the code, at a
directory with the sticky bit, and at one that is not 0700 yet and holds files
other than the collector's own (its identity, state, lock and buffer files, paths
your settings name, `lost+found`). If such a directory is the collector's, run
`chmod 700` on it first. The guard goes by what the directory holds, so **an
empty shared directory without the sticky bit is not recognised**: `enrol`
takes it for the collector's and closes it to everybody else.

The first contact trusts **one** CA bundle and nothing else (not the system
roots), and the collector never follows a redirect, so the token is only
sent to a server at `MEISCOPE_CORE_URL` whose certificate comes from that CA.
The bundle is, in order:

1. `--ca-bundle PATH`, if given;
2. else `MEISCOPE_CA_BUNDLE`, if set;
3. else the **Meiscope CA bundle built into the package**.

The file has at most 16 MiB. A link is followed only where nobody but the user
who runs `enrol` can change it: run with sudo, `enrol` refuses one in a
directory of another user, and a file there that belongs to a third user.

A file replaces the built-in bundle; it is never added to it. Whatever the
source, the bundle must hold CA certificates only: a leaf certificate, a
private key or any other PEM block is refused before any request. For
Meiscope's service nothing needs to be downloaded: the bundle ships with the
package (see "The Meiscope CA bundle" below).

`enrol` prints the bundle it trusts, with the SHA-256 of the bundle and of
each certificate, for example:

```text
trusting the Meiscope CA bundle built into this package (sha256 <bundle sha256>)
  CA CN=Meiscope Collector CA Root CA,O=Meiscope Collector CA, certificate sha256 <certificate sha256>
```

**If you installed with the v0.3 steps**, `MEISCOPE_CA_BUNDLE` is probably
still set (in `/etc/meiscope-collector/collector.env`, your shell or your
enrol command). Remove it for Meiscope's service: it replaces the built-in
bundle, and after a CA rotation it would make enrol fail or trust a retired
root. `enrol` shows "trusting the CA bundle from MEISCOPE_CA_BUNDLE …" and a
note while it is set.

Give the token through `--token-file PATH` or `--token-file -` (standard
input) rather than `--token`: command-line arguments are visible to other
users of the host. The token is never printed or logged, and `--token-file -`
does not show it when you type or paste it at a terminal. The older
`--token TOKEN` still works but is deprecated and prints a warning to that
effect.

If enrolment fails with "invalid, expired or already used", ask your
Meiscope admin for a new code (a reissue of the request's code in the
portal).

If `enrol` ends without an answer from the core (a network error after the
request was sent), it is not known whether the code was used. Try again with
the same code. If it is then refused as already used, the core did enrol the
collector and its answer was lost; the same holds when `enrol` says the
certificate "could not be kept". The portal then lists the collector as
enrolled, and a new code cannot be issued for that request: the admin files
a **re-register** request for that collector, and you enrol with its code.

`enrol` refuses to overwrite an existing identity; `enrol --replace` replaces it, see "Enrolling again".

### Running an enrolled collector

Once `enrol` has written an identity, `meiscope-collector run` (the systemd
unit's command) is **one long-lived process** that talks to the core only
over mTLS with that identity, at the core URL stored at enrolment:

| Task | What it does | How often |
|---|---|---|
| Certificate renewal | At two thirds of the certificate's lifetime: a new key **on this host**, a CSR, `POST /collector/v1/certificate` authenticated by the current certificate, then the new key and certificate replace the old ones together (one rename). The next request presents the new certificate. | once per lifetime (about every 20 days); after a failure, again after 30 s, 1 min, 2 min, ... at most 1 h (jittered) |
| Scan scopes | `GET /collector/v1/scopes`. Each scope is verified with the scope-signing keys pinned at enrolment, validated, and refused if its version is lower than the last accepted for its id (or the same version with other bytes). When a fetch fails, the last good set is kept; scopes the core no longer lists, or that have expired, are dropped. | `MEISCOPE_SCOPE_REFRESH` (5 min); after a failure, from 30 s doubling up to that interval |
| Certificate Transparency | Reads the owned domains from the core (`GET /collector/v1/owned-domains`), polls public CT sources for them and submits what it finds (`POST /collector/v1/observations`), as `ct-poll` does ([ct.md](ct.md)). | `MEISCOPE_CT_INTERVAL` (1 h) |
| Probing | Runs exactly the scopes the set holds now, each verified again against the pinned keys, with the same runner and ScanPolicy as a scope file ([probe.md](probe.md)): plan and deny list, rate per /24, one connection per target:port, windows, dry run, canary, pause (`POST /pause`). One scope runs at a time, so the per-/24 rate and one connection per target:port hold for the whole collector even when scopes overlap. The pinned keys are re-read every tick (a renewal may rotate them); if the scopes or keys cannot be read, nothing runs (fail closed). A scope the core stops listing, or that is replaced by a new version, has its run in progress cancelled at the next tick; a run also ends by itself at the scope's `not_after` or the end of the collector certificate, whichever is first, and nothing starts after the certificate has ended. Results go to `POST /collector/v1/observations` over the same mTLS client. | every 5 s the schedule checks what is due; each scope at its own rescan interval |

The service looks at the clock at least once an hour, so a renewal is not late
when the clock is corrected or the host stood still. If the clock goes past the
end of the certificate all at once while the service is running, it logs a
warning and looks again an hour later before it takes the certificate as expired.
With a clock that is past the end of the certificate at its start, it calls
nothing, looks at the clock again every minute and goes on when the clock is
corrected. **Check the clock of the host before you enrol again.** If the
service had taken the certificate as expired while it was running, restart it
after you corrected the clock.

**On Windows a renewed certificate is saved before it is used.** A power
loss within seconds can take a newly written file back there, and the core
ends the old certificate once the new one is used. So the service first
writes the renewal, with its new private key, to `renewal.pending` in the
state directory, and uses it only when that file has been on the disk for
30 seconds (after 12 hours at the latest, if Windows never says it is
written out). The file stays 30 seconds after use and is then removed. A
`renewal.pending` that does not belong to the identity on disk is deleted
and not used. One that cannot be read is set aside as `renewal.damaged`, with
an error in the log; the next renewal that is used removes it. If the core
refuses the certificate after that, enrol again (see "Enrolling again").
Both files are identity files: they can hold a private key, never copy them
off the host. Other systems replace the certificate in one step and have
neither file.

If the certificate expires without being renewed (the core was unreachable
for the last third of its lifetime, or refused every renewal), the collector
logs an error saying so, stops calling the core (every request would be
refused) and drops its scopes; `/healthz` keeps answering and `GET /status`
shows `"state": "expired"`. Enrol again with the code of a re-register
request (see "Enrolling again").

If the core refuses the collector's certificate (it answers HTTP 401 to the
collector's mTLS calls: the collector was revoked or retired in the portal),
the collector stops working for that core. Every mTLS call counts: scope
fetch, submission, owned-domains fetch and renewal. It acts on a second 401
for the same certificate at least one refresh interval
(`MEISCOPE_SCOPE_REFRESH`) after the first; a single 401 changes nothing,
and an answer that accepts the certificate in between forgets it, because a
request sent just before a renewed certificate takes over can be refused
once. A 401 to a request sent with a certificate that has been replaced
since is not counted at all. From then on it drops its scopes (nothing is probed; a run in
progress is cancelled within seconds and what it had seen is discarded,
with one warning that gives the count), stops polling Certificate
Transparency (a poll in progress is cancelled and keeps no progress), and
sends no observation. Two calls to the core go on: the scope fetch, which
is how the collector learns that it is accepted again, and, from `renew_at`
on, the certificate renewal with its usual back-off (a refused attempt is a
warning), so that a collector restored close to its expiry still renews.
`adapter run` and `ct-poll` are separate processes and do not know the
state: at the core's first 401 to one of their own calls they stop, also
with `--every`, send nothing more and exit with the error "the core refused
this collector's certificate (HTTP 401): …". With `MEISCOPE_BUFFER_DIR` the
observations of `adapter run` stay in the buffer and are sent by a later run
after recovery; `ct-poll` saves no progress, so a later run finds the same
entries again. Run once, they read the identity only when they start, so the
same error follows a renewal by the service since then: run the command
again. With `--every` they read it again at a 401, and before a cycle once
their certificate has expired (an expired certificate fails in the TLS
handshake, without a 401). If the service has renewed the certificate since,
for the same collector and core, they go on with the renewed one (logged at
info level); otherwise a 401 stops them, and after an expiry every cycle
fails with a logged error until a renewed certificate is on disk. The expiry
is judged by the clock of the host: one that is behind delays this until it
passes the expiry, and every cycle fails until then, so keep the host's clock
synchronised. Any other
answer or a network error does not stop `--every`: the next cycle tries
again. The collector logs one
error when the refusal is confirmed, "the core refused this collector's
certificate (HTTP 401): it was probably revoked or retired in the portal;
nothing is scanned or sent. …"; the scope fetches that fail after that are
logged at debug level only, except that a fetch failing otherwise than the
one before it (for example a network error while refused, or a proxy that
cannot be reached instead of the core; the same error with another local
port is not another kind) logs one warning
"scopes not fetched; keeping the last good set" (the 401s before the
refusal is confirmed each log that line as an error). `/healthz` keeps answering and
`GET /status` shows the certificate's `"state": "refused"` with
`refused_since`, and `"state": "refused"` for `probing` too. It keeps
asking for its scopes at the refresh interval: if the collector is restored
at the core, the first fetch that succeeds brings the scopes back and normal
operation resumes by itself (one info line says so). A network error, a 5xx
answer or 403 (for example `source_ip_not_allowed` after the collector moved
to another address) is not a refusal: the last good set is kept as before.

**Scope-signing keys are pinned at enrolment, and a renewal cannot add or
replace one.** The core's renewal answer may repeat the pinned keys or drop
one (the core retires a key), never anything else. A renewal is
authenticated only by TLS to the core, so letting it re-pin the keys would
let anyone who can answer as the core (a stolen CA key or core
certificate) sign scopes for this collector. An answer that adds or
replaces a key is refused: the collector logs the error "collector
certificate renewal refused: the core's answer changes the pinned
scope-signing keys" (naming the key ids), keeps its current certificate and
keys, and retries with back-off. If nothing changes, the certificate
expires and the collector stops (above).

**Rotating a scope-signing key therefore means re-enrolling every
collector** (maintainers): add the new key on the core, issue new codes,
and on each collector stop the service, move the state directory away,
enrol and start it again. The core keeps signing with the old key until
every collector has re-enrolled, then retires it (collectors accept that
renewal: it only drops a key). A renewal that names a key a collector has
not pinned is a misconfiguration or an attack: investigate it, do not work
around it.

Environment variables of an enrolled `run` (all optional):

| Variable | Default | Meaning |
|---|---|---|
| `MEISCOPE_STATE_DIR` | `/var/lib/meiscope-collector` | the identity written by `enrol`; its presence is what makes `run` an enrolled collector |
| `MEISCOPE_CORE_URL` | the URL stored at enrolment | may be left set; if it differs from the stored URL, `run` refuses to start (enrol again to move to another core) |
| `MEISCOPE_SCOPE_REFRESH` | `5m` | how often the scopes are fetched; `1m` to `1h` |
| `MEISCOPE_SCOPE_STATE_FILE` | `<state dir>/scope-versions.json` | the highest scope version accepted per id, so an older signed scope is refused after a restart too |
| `MEISCOPE_CT_INTERVAL` | `1h` | how often CT is polled; `15m` to `24h`, or `off` |
| `MEISCOPE_CT_STATE_FILE` | `<state dir>/ct-state.json` | CT progress (public data only); the other `MEISCOPE_CT_*` settings are in [ct.md](ct.md). `MEISCOPE_CT_DOMAINS` is ignored: the owned domains come from the core |
| `MEISCOPE_PROXY_URL`, `MEISCOPE_NO_PROXY`, `MEISCOPE_PROXY_CREDENTIAL`, `HTTPS_PROXY`, `NO_PROXY` | none | the proxy for calls to the core and to the Certificate Transparency services ("Proxy" below); mTLS runs through the proxy's CONNECT tunnel |
| `MEISCOPE_HEALTH_ADDR` | `127.0.0.1:8090` | the local listener of `/healthz` and `/status` ("Local listener" below); a port that cannot exist, such as 99999, is refused with the other settings before anything starts |
| `MEISCOPE_STATUS_REMOTE` | `false` | `true` lets `GET /status` answer callers that are not on loopback |
| `MEISCOPE_LOG_LEVEL`, `MEISCOPE_LOG_FORMAT` | `info`, `json` | logging |
| `MEISCOPE_SCOPE_FILE`, `MEISCOPE_SCOPE_KEYS` | none | **must not be set** on an enrolled collector (configuration error) |
| `MEISCOPE_INTERNAL_DENY` | none | addresses and blocks the collector never scans, whatever a signed scope says ("A local deny list" below) |
| `MEISCOPE_INTERNAL_ALLOW` | none | the private addresses and blocks the collector may scan; a private address not listed here is refused ("A local allow list" below) |
| `MEISCOPE_NETWORK_SEARCH` | `false` | Only `true` or `false`; any other word (also `1`, `yes` or `on`) stops the start. `true` lets this collector run a network range search that the core sends; otherwise the search order is held and logged, and nothing of it is contacted. A search also needs `MEISCOPE_INTERNAL_ALLOW`, and the deny list still wins |

### A local deny list

`MEISCOPE_INTERNAL_DENY` lists addresses and blocks the collector never
scans, on top of the link-local, cloud metadata and reserved addresses it
always refuses. It applies to every scan, against the address each name
resolves to and the one actually dialled, and wins over a signed scope. Any
IPv4 or IPv6 address is allowed in it, public ones too; a block is written as
a CIDR such as `10.20.9.0/28`. The entries are separated by commas:

```
MEISCOPE_INTERNAL_DENY='10.20.7.14,10.20.9.0/28,2001:db8:5::/48'
```

A device that has several addresses is left alone only when every one of its
addresses is listed, IPv6 too: the collector refuses a name when any of its
addresses is on the list, and checks a name again at every scan. The setting
is read when the collector starts; change it and restart the collector.

An empty or missing setting means no extra rule. A line the collector cannot
read — one entry that is not an address or a block, for example — stops all
scanning, but not the renewal of the certificate or the fetching of scopes;
`GET /status` then shows `"blocked": "deny_line"`. The log says the deny line
is the problem and which entry number is bad, also in metadata-only mode,
never the entry's content. The scan commands still stop with the error.

### A local allow list

`MEISCOPE_INTERNAL_ALLOW` lists the **private** addresses and blocks the
collector may scan. It is the counterpart of the deny list: a private address
that is not on this list is refused, whatever a signed scope says, and a public
address is not covered by it at all. Only the private ranges count —
`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `fc00::/7` — and a block
must be an IPv4 block of `/8` or narrower, or `fc00::/7` or narrower. A public
address, a loopback block such as `127.0.0.0/8`, an IPv4 block wider than `/8`,
or an IPv6 block wider than `fc00::/7` is an error, so a typo is never silently
ignored. Entries are single addresses or CIDR blocks, separated by commas:

```
MEISCOPE_INTERNAL_ALLOW='10.20.7.14,10.20.9.0/28,fd00::/8'
```

Keep the line **as narrow as possible**: list only the addresses and blocks a
signed scope is meant to scan, never a whole range a device you did not mean to
scan could sit in.

An empty or missing setting means **no private address is scanned**, in any
scan, and the service logs one message at the start that names the setting;
`GET /status` then shows `"internal_allow": "missing"`. Put a device that must
never be contacted in `MEISCOPE_INTERNAL_DENY`, not here: the deny list wins
over the allow list, and so do the link-local, cloud metadata and reserved
addresses the collector always refuses. A fragile device that must not be
scanned belongs in `MEISCOPE_INTERNAL_DENY` too, whatever this list says. The
setting applies to every scan, against the address each name resolves to and
the one actually dialled, and a name is checked again at every scan. It is read
when the collector starts; change it and restart the collector.

The setting does not cover public addresses or public IPv6: a device reachable
only at a public IPv6 address is not protected by `MEISCOPE_INTERNAL_ALLOW` —
list it in `MEISCOPE_INTERNAL_DENY` if it must never be contacted. It is a
limit on what this collector will scan, not on what a signed scope can order:
someone who can answer as the core (or sign a scope) can still order a scan of
any private address inside the allowed ranges, so keep those ranges as narrow
as possible.

A line the collector cannot read does not stop it: public targets still run,
and only private addresses are refused, as if the setting were empty. The log
says the allow line is the problem and which entry number is bad, also in
metadata-only mode, never the entry's content. `GET /status` then shows
`"internal_allow": "unreadable"`, and `blocked` is not set for it. In
metadata-only mode the log never shows the refused addresses or the line to
paste: only the count and the one-line hint are shown. When a run refuses
private addresses because they are not on the list, the log names the setting,
the number of addresses not scanned, and a corrected line to paste; the log
says this line replaces the one you have. Above 100 distinct addresses it gives
only the number and says the owner changes the line on the collector.

The CA bundle given to `enrol` (built in, `--ca-bundle` or
`MEISCOPE_CA_BUNDLE`) is used only for the first contact; every later call
to the core trusts only the CA bundle pinned in the state directory.
An enrolled `run`, and `ct-poll` on an enrolled host, do not read
`MEISCOPE_CA_BUNDLE` at all, so it may stay set in `collector.env` even when
the service user cannot read the file (the unit's `ProtectHome=yes` hides
`/root` and `/home`). `adapter run` still reads it, for the customer's own
APIs that its adapters call; on an enrolled host, and in every release
build, never for the core. Only a development build on a host that is not
enrolled also uses it for the core, with a warning (below).

That holds for `run`, and for `adapter run` and `ct-poll` when they are
started on the enrolled host with the same state directory
(`MEISCOPE_STATE_DIR`): they read the identity, present the collector
certificate and trust only the pinned bundle for the core; the system roots
and `MEISCOPE_CA_BUNDLE` are not used for that connection. They never renew
the certificate (`run` does). They read the identity when they start; with
`--every` they read it again at a 401 and once their certificate has
expired (above). If the state directory cannot be read when they start, the identity cannot be loaded,
or `MEISCOPE_CORE_URL` names another core than the one enrolled with, they
stop with an error instead of falling back.

**On a packaged install (deb, rpm) these two commands cannot use the
identity in this release.** The state directory belongs to the service's
dynamic user and is readable by that user only; the identity loader accepts
files owned by the calling user or by root, so root is refused ("owned by
uid …, not by the collector's user") and any other user cannot read the
directory. The enrolled service polls Certificate Transparency itself, so
`ct-poll` is not needed there. Adapter collection (`adapter run`) to
Meiscope's service is therefore not available from a packaged install in
this release; it works as a dry run by root, and against a core only where the
command runs as the user that owns the state directory (the container
image, or a host where `MEISCOPE_STATE_DIR` belongs to that user).

**Run them from a scheduler, one run per interval** (a systemd timer, cron),
not as a long-lived `adapter run --every` or `ct-poll --every`. Each run then
starts with the certificate that is current, and one that stopped at a 401
is tried again at the next interval. A long-lived process does not need a
restart after a renewal: it keeps the certificate it holds until the core
answers 401 or that certificate expires, and then takes the renewed one from
the state directory. The cycle in which the certificate expires can fail;
the next one uses the renewed certificate.

**No identity in the state directory: release packages refuse to submit.**
Observations are sent to the core only with the collector certificate, over
the pinned connection made at enrolment. With `MEISCOPE_CORE_URL` set and no
identity:

- `adapter run` and `ct-poll` stop before any network call with "this host
  is not enrolled … run "meiscope-collector enrol" … or unset
  MEISCOPE_CORE_URL for a dry run";
- `run` with a scope file (`MEISCOPE_SCOPE_FILE`) stops at start with the
  same error;
- `run` without a scope file keeps serving `/healthz` and logs one warning:
  the collector is not enrolled, nothing is collected or sent, run
  `meiscope-collector enrol`. A service started before `enrol` must be
  restarted after it (see the install steps above).

Without `MEISCOPE_CORE_URL` the commands do a dry run, as before: the
observations are written out and nothing is sent. A dry run also needs to read
the state directory when there is one; without a state directory it works for
every user.

Only a development build (`task build:dev`, `-tags devcredentials`; never
shipped) submits from a host that is not enrolled: it calls the core without
a client certificate, checks the core's TLS certificate against the system
roots (`adapter run` also against `MEISCOPE_CA_BUNDLE`) instead of a pinned
CA, and logs a warning that says so. That is for development and lab cores
only.

"No identity" means the identity file is missing. A state directory that
cannot be examined (no permission, a path that is not a directory) is an
error, "state directory …: the identity could not be read", for `enrol`,
`run`, `adapter run`, `ct-poll`, `ct-baseline` and `receiver run`; it is never
treated as "not enrolled".

No HTTP client of the collector follows redirects (to the core, CT services
or adapter APIs): a 3xx answer is an error that names the status and the
target host, so a request body, token or key is never replayed to a URL
nobody configured. Point the configuration at the final URL.

### Enrolling again

A collector enrols again when its certificate expired, when the scope-signing
key is rotated, or when its identity was lost. The admin files a
**re-register** request for the collector in the portal; its code replaces
the collector's certificate and keeps its id, authorisation and scopes.

```sh
sudo systemctl stop meiscope-collector
sudo sh -c 'set -a; . /etc/meiscope-collector/collector.env; meiscope-collector enrol --replace --token-file -'
sudo systemctl start meiscope-collector
```

On Windows, stop the service first (`Stop-Service MeiscopeCollector` in an
administrator PowerShell), then run the `enrol` command the portal shows with
`--replace` added; `enrol` starts the service again and waits until it runs
enrolled.

`enrol --replace` needs the service stopped: while it runs, the state
directory is in use and `enrol` stops before it uses the code. Plain `enrol`
still refuses a server that holds an identity, and says so.

What `enrol --replace` does:

- Every local check runs before the code is sent, as for a first enrolment.
  A refused code, or a core that does not answer, changes nothing: the old
  identity stays in place and works.
- Once the core has issued the new certificate, the old identity files
  (`identity.pem`, `identity.json`, `ca.pem`, `scope-keys.json`, and a
  renewal still under way, on Windows `renewal.pending` and
  `renewal.damaged`) are renamed in the state directory to names that begin
  with `replaced-<date and time>.`, and the new identity is written.
  A journal, `replace.journal`, records each step first. If anything fails,
  the old files get their names back and the old identity works as before;
  if the power goes, the next start of the service (or the next `enrol`)
  ends the step the same way: the new identity is kept only if it was saved
  whole, otherwise the old one is back. A journal that cannot be read stops
  the service with an error naming it, and nothing is changed; the old files
  are then still under their `replaced-` names.
- When the new identity is saved, the old private key is deleted (the old
  `identity.pem` and a key of a renewal under way). The other old files are
  kept under their `replaced-` names; `enrol` prints which.
- A re-register request keeps the collector id. The data of the collector
  then stays where it is: CT progress (`ct-state.json`), the accepted scope
  versions, the search position, the pause state and a buffer go on where
  they were.
- If the core enrols the server as **another** collector (another id or
  another core, or the old identity cannot be read), the data of the old
  collector is put aside too, under the same `replaced-` names, so that none
  of it reaches the new collector: `scope-versions.json`, `ct-state.json`,
  `search.json`, `pause.json` and the buffer files. A stop set with
  `POST /pause` holds on: resume it when the new collector may scan. If
  `MEISCOPE_SCOPE_STATE_FILE`, `MEISCOPE_CT_STATE_FILE`,
  `MEISCOPE_BUFFER_DIR`, `MEISCOPE_ADAPTER_STATE_FILE` or
  `MEISCOPE_RECEIVER_DIR` names a place outside the state directory,
  `enrol --replace` refuses before it uses the code: move that data into the
  state directory, or away, and remove the setting.
- The credential file, the vault settings and `collector.env` are **not** put
  aside: the new collector reads them as they are. If the server now works
  for another customer, replace or remove them before you run
  `enrol --replace`, so that the old customer's platform credentials are
  never used for the new one.

The `replaced-` files stay readable only by the collector's account, as the
rest of the state directory. Delete them once `GET /status` shows
`"enrolled": true` for the new identity and the old data is no longer
needed; under another collector, keep them as long as you may need to look
up what the old one had not yet sent.

```sh
sudo sh -c 'rm /var/lib/private/meiscope-collector/replaced-*'
```

Do **not** move or delete the state directory itself, or its lock files
(`*.lock`). On a packaged install `/var/lib/meiscope-collector` is a
link to `/var/lib/private/meiscope-collector`, which systemd manages:
moving the link away and enrolling leaves two directories, and the service
then fails to start ("Failed to set up special execution directory"). If
that has happened: stop the service, delete `/var/lib/meiscope-collector`
(the new, root-owned directory) and put the link back with `sudo ln -s
private/meiscope-collector /var/lib/meiscope-collector`; the code used by
that `enrol` is spent, so ask for a new re-register request.

Metadata-only mode is not offered by this version. On a collector that is set up
for it all the same, a new `identity.pem` has no mark of the mode, so
nothing is collected until `privacy init` has run again. It keeps the hostname
key. If a `privacy rotate` was begun and not finished, finish it before you enrol
again. If it is too late for that, run `privacy init`, not `privacy disable`: both
keys are still in the credential file, `init` goes on with the new one and keeps
the old one for looking up old names. `privacy disable` would keep only the new
one, which no name was sent with. Its output then has the id of the key that it
removed, and a backup of the credential file from before still has that key.

### Removing a collector

1. **In the portal first: revoke or retire the collector.** Until then its
   certificate is valid and can be renewed by whoever holds its private key.
   Removing the software does not tell the core.
2. Remove the package:

   ```sh
   sudo apt-get purge meiscope-collector      # Debian, Ubuntu: stops the service, deletes the identity
   sudo dnf remove meiscope-collector         # RHEL, Fedora: stops the service
   sudo rm -rf /var/lib/private/meiscope-collector /var/lib/meiscope-collector   # rpm, or after "apt-get remove"
   ```

   Removing the package stops and disables the service; it refuses to go on
   if the service cannot be stopped. A deb **purge** also deletes the state
   directory (the private key, certificate, pinned CA and scope keys). A
   plain `remove`, and every rpm removal, keeps the state directory and says
   so: delete it by hand as above.
3. `/etc/meiscope-collector/` keeps any file you added (a CA bundle, for
   example); delete it if you no longer need it. The buffer, CT and adapter
   state files are wherever you configured them (`MEISCOPE_BUFFER_DIR`,
   `MEISCOPE_CT_STATE_FILE`, `MEISCOPE_ADAPTER_STATE_FILE`).

A collector that is revoked or retired in the portal but still installed is
refused by the core at every call. Within about two scope refresh intervals
it drops its scopes and stops scanning, polling and sending; its log has the
error "the core refused this collector's certificate (HTTP 401) …" and
`GET /status` shows `"state": "refused"`. It goes on asking the core for its
scopes at the refresh interval until it is removed: remove it.

### Local listener

`MEISCOPE_HEALTH_ADDR` serves:

| Path | Who may call it |
|---|---|
| `GET /healthz` | anyone who can reach the address (liveness for container probes). It answers `{"status":"ok"}` and nothing else: no version or commit (run `meiscope-collector version` on the host for those) |
| `GET /status` | loopback only: the caller's address **and** the `Host` header must be `localhost`, `127.0.0.1` or `[::1]` (any port). `MEISCOPE_STATUS_REMOTE=true` opens it to other callers |
| `POST /pause`, `POST /resume` | loopback only, always, whatever address the listener binds ([probe.md](probe.md)) |

Every path but `/healthz` also refuses cross-site requests: an `Origin`
header, when present, must name a loopback host. Anything refused gets 403
and changes nothing. The `Host` check stops a web page from reaching these
endpoints through DNS rebinding; the address check stops other hosts.

What an operator sees:

```text
$ journalctl -u meiscope-collector
{"level":"INFO","msg":"enrolled collector running","collector_id":"0b7f…","core_url":"https://core.example","certificate_not_after":"…","renew_at":"…","scope_refresh":"5m0s","ct_interval":"1h0m0s"}
{"level":"INFO","msg":"scope accepted","scope":"7d0f…","version":3,"targets":12,"not_after":"…"}
{"level":"INFO","msg":"collector certificate renewed","collector_id":"0b7f…","not_after":"…","renew_at":"…"}
{"level":"WARN","msg":"collector certificate renewal failed; retrying","attempt":1,"retry_in":"24s","error":"…"}

$ curl -s http://127.0.0.1:8090/status
{
  "enrolled": true,
  "privacy": { "mode": "full" },
  "collector_id": "0b7f3c52-…",
  "core_url": "https://core.example",
  "certificate": {
    "state": "valid",
    "not_before": "…", "not_after": "…", "renew_at": "…",
    "renewal": { "last_renewed": "…", "consecutive_failures": 0, "expired": false }
  },
  "scopes": { "count": 1, "ids": ["7d0f…"], "last_fetch": "…", "last_attempt": "…", "refused_in_last_fetch": 0 },
  "probing": { "state": "active", "scopes": 1, "running": 0, "last_tick": "…" },
  "ct": { "enabled": true, "interval": "1h0m0s", "last_poll": "…" }
}
```

`privacy.mode` is `full`: observations are sent with their host names. It is
`unknown` while the service does not know the mode, and nothing is sent then.
The value `metadata_only`, with `key_id` and `dropped` (how many observations
were left out, by reason), belongs to a mode that this version does not offer.

`blocked` is there only while nothing is scanned or polled because of the setup
of this host. `state_directory_locked` means that the service does not have the
lock of the state directory ("Locks in the state directory" below).
`privacy_mode` means that `MEISCOPE_PRIVACY_MODE` or a mark in `identity.pem`
asks for metadata-only mode. This version has no such mode, so it collects
nothing rather than send host names; the log says what it found. The same
happens when the credential file holds a `hostname_key` without that mark, or is
there and cannot be read, because it may hold one. The service looks at the file
that its settings name and at `credentials.age` in the state directory. If
`privacy init` ends with an error or is interrupted, then in a version that
offers this mode do not start the service before the command has worked: the
key may be in a place that the service does not know, and host names would then
be sent. To go on without the mode, see "End metadata-only mode" below. The
certificate is still renewed and scopes are still fetched. `adapter run`,
`ct-poll`, `ct-baseline` and `receiver run` then stop with the same message. The service
looks once, at its start: restart it after a change.
`deny_line` means that `MEISCOPE_INTERNAL_DENY` cannot be read: every scan is
refused as a whole, but the certificate is still renewed and scopes are still
fetched ("A local deny list" above).

`internal_allow` is `ok`, `missing` when `MEISCOPE_INTERNAL_ALLOW` is not set,
or `unreadable` when it cannot be read ("A local allow list" above). `missing`
and `unreadable` do not set `blocked`: the service keeps running and public
targets still run, only private addresses are refused.

`probing.state` is `active`, `paused` (after `POST /pause`), `refused` (the
core refuses the collector, see `certificate.state`; a paused collector
stays `paused`) or `stopped` (the certificate expired). `certificate.state` is `valid`, `renewal_failing` (renewal is being retried;
the current certificate still works), `refused` (the core answers 401 to
this collector: revoked or retired in the portal; `certificate.refused_since`
is the time of the first refusal, and `scopes.count` is 0) or `expired`. The fields that are
not always there: `certificate.refused_since` (only in state `refused`),
`certificate.renewal.last_renewed` and `certificate.renewal.last_error`,
`scopes.last_fetch`, `scopes.last_attempt` and `scopes.last_error` (the
last failed fetch; it stays until a fetch succeeds), `scopes.stopped` (the
reason, once the certificate has expired: no scope is fetched any more),
`probing.last_tick`, and `ct.interval`, `ct.last_poll` and `ct.last_error`.
A URL in an error text is shown without user name, query string or
fragment. `/status` never shows
keys, tokens or credentials; `/healthz` is unchanged (liveness only).
`/status` is served only by an enrolled collector.

The systemd unit runs as a dynamic unprivileged user whose state directory
is `/var/lib/meiscope-collector` (mode 0700); systemd hands the identity
written by `sudo … enrol` to that user when the service starts.

Run one `run` per state directory, never two: `run` is the only command
that renews the certificate and writes the identity, and two of them would
each renew and overwrite the other's key and certificate. `adapter run` and
`ct-poll` only read the identity and never renew, so they do not disturb the
service's certificate. An enrolled `run` already polls CT itself
(`MEISCOPE_CT_INTERVAL`), so a `ct-poll` next to it is not needed; if you
run one anyway, do not point its `MEISCOPE_CT_STATE_FILE` at the service's
`ct-state.json`: both would save to it and overwrite each other's progress.

On a packaged install only root and the service's user can read the state
directory. A standalone `adapter run` or `ct-poll` started as any other
user stops with "the state directory could not be read"; it does
not submit, and a dry run stops too. Being able to read the directory is not enough either: the
identity is loaded only when its files belong to the user running the
command or to root. Until the service has first started, the files written
by `sudo … enrol` are root's and the command must run as root. Once the
service has started, they belong to the service's user: the command must
then run as that user, and as root it stops with "… is owned by uid …, not
by the collector's user (uid 0) or root".

### Show how metadata-only mode is set up

This version does not offer metadata-only mode. `privacy status` works all the same
and changes nothing; the service can go on. Like the next two commands it does not
see the settings of the service unless they are loaded first:

```sh
sudo sh -c 'set -a; . /etc/meiscope-collector/collector.env; meiscope-collector privacy status'
```

It shows the mode, the reason when nothing is collected, the mark in `identity.pem`,
the setting, and the ids of the hostname keys in the credential files. The keys
themselves are never shown. The exit code is 0 when the collector would collect
with this setup, and 1 when it would not or when that cannot be told. The service
reads its mode only when it starts: what it does now is in `GET /status`.

"Cannot be told" means that the command does not see `MEISCOPE_PRIVACY_MODE`. The
settings were not loaded, or the setting is not among them; the command cannot tell
these two apart. It then says what holds if it is not among them. For a clear answer
and exit code 0 on a collector that sends host names as they are, add
`MEISCOPE_PRIVACY_MODE=full` to `collector.env`. It means the same as no setting.

A container has no `collector.env`. Start it with `-e MEISCOPE_PRIVACY_MODE=full`, or
give the setting to the command; `docker exec` then gets a clear answer and exit code 0:

```sh
docker exec -e MEISCOPE_PRIVACY_MODE=full meiscope-collector /usr/bin/meiscope-collector privacy status
```

Without the setting, `privacy status` in a container always ends with exit code 1.

### Copy the hostname key to another collector

For a collector that is set up for metadata-only mode. All collectors of a company
need the same hostname key; otherwise the same host has another name on each of them.
**Whoever has the key can find out host names from their hashes.**

```sh
sudo sh -c 'set -a; . /etc/meiscope-collector/collector.env; meiscope-collector privacy export --out /root/hostname-key'
```

The file is new, and only the user who runs the command can read it, on Windows also
administrators. A file that exists is never replaced, and the state directory is
refused. A file system that cannot keep a file from other users, such as FAT, is
refused too. On Windows the file must be in a folder on a fixed drive.

1. Move the key through your vault to the other collectors.
2. Stop the service there. Run `privacy init --key-file -` with the key on standard
   input, or `privacy rotate --confirm-new-names --key-file -` if that collector had
   another key until now. Load the settings of the service first, as above.
3. Compare the key id that both commands print.
4. Delete the file here and there. A disk, a snapshot or a backup can keep a copy.

If the command is interrupted, a file with a name such as
`.hostname-key.meiscope-key-…` can stay in that directory, with the key in it,
readable for the same user only. The same command removes it before it writes the
file the next time; or delete it yourself. If the change of a key was begun and not
finished, the command refuses until `privacy rotate` has worked.

**With a pipe.** `--out -` writes the key to standard output, for a pipe into the
command of your vault, so that no readable file is made. The command refuses when its
standard output is a terminal, a file (`>` in a Linux shell) or a socket, such as
that of the system log. It cannot see more than that. Started through `docker exec`,
`kubectl exec`, `ssh` or PowerShell it has a pipe in any case, and what is at the end
of that pipe gets the key: **without `|` behind the command the key is on your screen,
and `>` writes it to a file that others may be able to read.** Always put `|` and the
command of your vault behind it, or use `--out FILE`.

**From a container.** The image has no shell, so let the host write the file. Here
`umask 077` keeps it from other users, and `set -C` from replacing a file:

```sh
docker exec meiscope-collector /usr/bin/meiscope-collector privacy export --out - \
  | (umask 077; set -C; cat > hostname-key)
```

With `--out -` the command cannot see what the command behind the pipe does. It says
"The hostname key was sent to standard output", not that a file was made. If `hostname-key`
exists already, `set -C` refuses with "cannot overwrite existing file" and the old file
stays; the old file also has 64 bytes. Compare the key id at the end (step 3) with the
key id the command printed. With `--out FILE` an existing file is refused by the command
itself ("a file or directory with this name already, and it is never overwritten") and
nothing is written.

Look at the size: 64 bytes. An empty file means that the command was refused; delete
it. Do not use `-t`, and never `docker run` with `--out -`: Docker keeps the output of
a container in its log. What `docker exec` writes is not in that log. In Kubernetes use
`kubectl exec <pod> -- /usr/bin/meiscope-collector privacy export --out -` with the
same second line. In the other container, stop the collector first and give the key
with `-i`:

```sh
docker stop meiscope-collector
docker run --rm -i -v meiscope-collector-state:/var/lib/meiscope-collector \
  ghcr.io/uvamai/meiscope-collector@sha256:<digest> privacy init --key-file - < hostname-key
```

**In PowerShell** use `--out FILE`. PowerShell writes the file behind `>` itself, with
the rights of the folder and in another encoding, which `privacy init` refuses. It has
no `<`: give the key with
`Get-Content FILE | meiscope-collector privacy init --key-file -`.

### End metadata-only mode

`privacy disable` takes a collector out of metadata-only mode, or out of a setup
that was begun and not finished. It works in this version too, although the mode
is not offered yet. Stop the service and every other command of the collector,
then run it as root. A plain `sudo` command does not see the settings of the
service, so the command loads them first: if they name another credential file,
the hostname key in it would otherwise stay in use, and the collector would stay
stopped.

```sh
sudo systemctl stop meiscope-collector
sudo sh -c 'set -a; . /etc/meiscope-collector/collector.env; meiscope-collector privacy disable --confirm-clear-names'
```

It removes the mark from `identity.pem` and then takes the hostname key out of
use, in the credential file that the settings name and in the one in the state
directory. Remove `MEISCOPE_PRIVACY_MODE=metadata_only` from `collector.env` as
well: with it nothing is collected. **From the next start the collector sends
host names as they are.** If the command is interrupted or ends with an error, do
not start the service before it has worked. The last lines of its output say what
became of the hostname key.

Without another flag the key stays in the credential file under the name
`hostname_key_previous`, only for looking up old names. Only one such key is
kept: if the key had been changed before, the one from before that change is
removed, and the output says so, with its id. Who can read that file and its key
file can still find out which host an old name in Meiscope belongs to. With
`--delete-key` the command deletes this key too, and the one before it, in both
places:

- Without a backup of the key nobody can find out any more which host an old name
  belongs to, Meiscope included.
- If you set the mode up again later, every host gets another name than before.
- Backups of the credential file still have the key, and a disk can keep the
  content of a deleted file for some time.

Observations that waited in the local buffer under the old names are dropped at
the next `adapter run`, and the adapters read everything again. What a source no
longer has is not sent. The log says how many were dropped.

If a change of the key was begun and not finished, the command removes the new key,
which was not used yet, and keeps the old one. The output has the id of the
removed key; note it, because a later run does not repeat it.

**After you put `identity.pem` back from a backup that is older than the last
change of the key, this is wrong:** the new key was used then. In a version that
offers the mode run `privacy rotate --confirm-new-names` first, with the settings
of the service as above.

- If the key was changed once since that backup, `rotate` finishes with the key that
  is in use. Its output says that every host gets a new name: that happened at the
  change before, and does not happen again. Then run `privacy disable`.
- If the key was changed more than once, `rotate` stops, because the key of that
  backup is not here any more. Do **not** add `--key-lost` to `rotate`: every host
  would get another name. Run `privacy disable`, and add `--key-lost` there if it
  asks for it. The key that is in use stays for looking up old names.

The command changes nothing in these three cases:

- **The hostname key is not there, and no settings name another file.** Run the
  command as above, with the settings of the service. Only if the service has no
  `MEISCOPE_CREDENTIAL_FILE` and the key is lost for good, add `--key-lost`.
- **The mark is damaged.** Put the files of the identity back from your backup, or
  enrol the collector again. If the backup is older than the last change of the
  key, see above.
- **A credential file is there and cannot be read.** It may hold the hostname key.
  Put it and its key file back from the same backup. Without a backup, move both
  files away and run the command that the message names: `privacy init` when the
  state directory still has a copy of the key (no host gets a new name),
  `privacy rotate` when a change of the key was begun, or `privacy rotate
  --key-lost` when the key is lost for good (the names that were sent with it
  can then no longer be looked up). The command makes a new credential file and
  key file; store the other credentials again with `credential set`.

### Locks in the state directory

The collector keeps empty lock files (`*.lock`) in the state directory. They
stay there; do not delete one while the collector runs.

On an enrolled host the service and the commands `adapter run`, `ct-poll`,
`ct-baseline` and `receiver run` share the lock `privacy.lock` as long as they
run. They do not disturb each other. `privacy status` and `privacy export` share it
too, for the moment that they take. A command that changes the setup of the
collector needs the lock alone: `privacy disable`, and `enrol`. It waits up to 10
seconds, then it stops with "stop the service first". Nothing was changed then,
and the code of `enrol` was not used.

- A command that finds the lock taken waits up to 10 seconds, then it stops with
  "another command is changing the setup of this collector". Run it again
  later.
- `privacy export --out FILE` also takes `credentials.lock` in the state directory, so
  that two of them do not write at the same time.
- The service starts all the same and renews its certificate, but it scans and
  polls nothing. It tries again every minute. The log says so once, and
  `GET /status` shows `"blocked": "state_directory_locked"`. If this lasts, look
  for a command of the collector that still runs, or for a state directory on
  which the service cannot write.

With containers this holds for all that use the same volume: stop every one of
them before you enrol again. The lock works between containers on one host
when the volume is on a local file system; do not share a state directory
between hosts.

## The Meiscope CA bundle

`enrol` trusts the Meiscope CA bundle built into the binary unless
`--ca-bundle` or `MEISCOPE_CA_BUNDLE` names another file. Releases carry it
from the first release after the live root is committed: until then the
file in the repository is empty, a development build has no built-in bundle
(enrol then needs `--ca-bundle`), and the release workflow refuses to build
any artefact, binaries, packages or image. The deb, the rpm and the
container image also carry a copy at
`/usr/share/meiscope-collector/meiscope-collector-ca.pem`, and each release
attaches it as `meiscope-collector-ca.pem` (in `SHA256SUMS`, signed like the
other files). It holds public CA certificates only, never a private key.
To check what you are trusting:

```sh
sha256sum /usr/share/meiscope-collector/meiscope-collector-ca.pem   # compare with the release notes and the portal
openssl s_client -connect <core-host>:8443 -servername <core-host> \
  -CAfile /usr/share/meiscope-collector/meiscope-collector-ca.pem </dev/null   # "Verify return code: 0 (ok)"
```

**Where it comes from (maintainers).** The bundle is the root certificate
of Meiscope's collector CA (step-ca, generated on the service host; its key
never leaves that host). Its public certificate is committed to this
repository as `internal/cabundle/meiscope-collector-ca.pem`, next to
`meiscope-collector-ca.pem.sha256` (the `sha256sum` line), through a
reviewed pull request. The build embeds that file (`go:embed`), so every
artefact of a commit carries the same bytes and the release signatures cover
them. Nothing is fetched at build time and the build needs no access to the
service or its CA: a checkout of the commit is enough to rebuild the same
bundle. The release workflow refuses to build when the file is empty, holds
anything but CA certificates (a private key above all), or does not match
its pin (`TestBuiltInBundle` with `MEISCOPE_REQUIRE_CA_BUNDLE=1`).

To add or replace it, someone with access to the service host copies the
public root certificate (the CA's `root_ca.crt`), and a second person checks its
SHA-256 on that host against the pull request before it is approved. The
pin changes in the same pull request, so it only catches accidents: that
host check is the real control, and the pull request **records who did it**
(the "Meiscope CA bundle" section of the pull request template: who copied
the file, who checked it on the host, when and how).

**Rotation (maintainers).** The built-in bundle is only the first-contact
trust. An enrolled collector trusts the `ca_bundle` the core returned, and
re-pins it at every renewal, which is itself verified against the pinned
roots. So both sets must hold the new root before the core's certificate
moves to it:

1. Make the new root on the service host (its key stays there).
2. Make the core return the old and the new root in `ca_bundle`
   (`MEISCOPE_COLLECTOR_CA_BUNDLE`), and wait one collector certificate
   lifetime (30 days), so every enrolled collector has renewed and pinned
   both.
3. Pull request: append the new root to `meiscope-collector-ca.pem` (old
   root first), update the `.sha256` pin, and put both fingerprints in the
   release notes; the second person checks both on the host. Release.
4. After steps 2 and 3, switch the core's collector certificate to the new
   root. Packages from before step 3 can no longer enrol: they need the new
   release (or `--ca-bundle` with the new root). The portal's install steps
   name the release.
5. Make the core return only the new root in `ca_bundle`; after one more
   certificate lifetime, retire the old root.
6. Pull request: remove the old root from the bundle, update the pin;
   release.

**Compromised root.** It cannot wait for the overlap:

1. **Tell every site to stop its collector service at once**
   (`sudo systemctl stop meiscope-collector`, or stop the container), before
   anything else. Until a site has stopped or re-enrolled, its collector
   still trusts the compromised root, so whoever holds that key can stand in
   for the core to it.
2. Replace the bundle and the core's certificate together (steps 3 to 6 at
   once) and release.
3. Each site installs the new release, moves its state directory away,
   enrols with a new code and starts the service again. Collectors that were
   not stopped stop working anyway once the core has moved, since their
   pinned roots no longer verify it.

**What is exposed until a site has stopped or re-enrolled:**

- Everything the collector sends to whoever answers as the core: its
  observations (certificates and their bindings: public data and metadata,
  never private keys or credentials) and its renewal requests (CSRs).
- **At the collector's next renewal, its trust in the core.** The renewal
  answer replaces the pinned `ca_bundle`, so an impostor that answers a
  renewal can make the collector trust its own root from then on, and keep
  answering as the core after the real root is fixed. It cannot change the
  scan targets: a renewal may not add or replace the pinned scope-signing
  keys (the collector refuses it and keeps its identity), so scopes still
  need the keys pinned at enrolment. It can still withhold scopes (an empty
  list stops probing) or drop keys, which only stops work.

That second point is why the services must be stopped at once, not only
re-enrolled as each site gets to it.

## Container

The image runs `meiscope-collector run` as the distroless `nonroot` user;
keep the state directory on a volume so the identity survives restarts. For
the size of a volume that holds a buffer see "Local buffer".

```sh
# once: enrol into the volume. -t lets the collector ask for the token
# without showing it; to pipe the token in, leave -t out.
# A release image carries the Meiscope CA bundle (see "The Meiscope CA
# bundle"), so nothing else is mounted.
# For another core, add -v "$PWD/core-ca.pem:/etc/meiscope/core-ca.pem:ro"
# and -e MEISCOPE_CA_BUNDLE=/etc/meiscope/core-ca.pem.
docker run --rm -it \
  -v meiscope-collector-state:/var/lib/meiscope-collector \
  -e MEISCOPE_CORE_URL=https://<core> \
  -e MEISCOPE_COLLECTOR_NAME=<name> \
  ghcr.io/uvamai/meiscope-collector@sha256:<digest> enrol --token-file -

# then run it
docker run -d --name meiscope-collector --restart unless-stopped \
  -v meiscope-collector-state:/var/lib/meiscope-collector \
  ghcr.io/uvamai/meiscope-collector@sha256:<digest>
```

Inside the container the listener binds `0.0.0.0:8090` so the orchestrator
can reach `/healthz`; publish that port only on a private network, if at all.
`/status`, `/pause` and `/resume` still answer only loopback callers. The
image has no shell or curl, so call them from a helper container that shares
the collector's network namespace (its `127.0.0.1` is the collector's):

```sh
docker run --rm --network container:meiscope-collector \
  curlimages/curl@sha256:<digest> -s http://127.0.0.1:8090/status
```

In Kubernetes, use `kubectl debug -it <pod> --image=<curl image> --target=<container>`
or a sidecar, and call `http://127.0.0.1:8090/...` from there. Set
`MEISCOPE_STATUS_REMOTE=true` only if a monitoring system must read
`/status` over the network.

## Windows

### Install on Windows Server

The release page has an MSI for Windows Server 2022 and 2025 (x64). It is not
signed with a code-signing certificate; a paid certificate comes when a
Windows-native customer asks for one. Because of that, do two things:

1. **Verify the download.** Compare the file's SHA-256 with the one the
   release page shows: `Get-FileHash .\meiscope-collector_<version>_windows_amd64.msi`
   must print the same value. Do not install a file whose hash differs.
2. **Expect the unknown-publisher prompt.** SmartScreen or the installer will
   say the publisher is unknown. After the hash check, continue.

The MSI installs the collector as a native Windows service under the virtual
account `NT SERVICE\MeiscopeCollector`, into
`C:\Program Files\Meiscope Collector` only. Put the settings into
`collector.env` in `C:\ProgramData\Meiscope Collector`, then run `enrol` as
an administrator with the command the portal shows: it enrols, restarts the
service and waits until the service runs enrolled. The one-time code is only
used after every check has passed, so a refusal does not spend it.

An update (a newer MSI) keeps the state, the settings and the logs; a
downgrade is refused: to go back, remove the program and install the older
MSI, which finds the kept state. A failed update leaves the old version
running. A plain removal keeps the state, the settings and the logs;
`msiexec /x <msi> DELETESTATE=1` removes them too, and the event log says
what stayed or could not be deleted.

### The service in the event log

The service writes to the Windows event log under the source
"MeiscopeCollector". What a crash of the program itself prints goes to
`C:\ProgramData\Meiscope Collector\logs\crash.log` (on other systems it goes
to standard error, and so to the journal). Only SYSTEM, administrators
and the service can read `crash.log`, and it is never sent. It is kept up to
1 MiB and emptied at the next start when it is larger. Its text can hold the
name of a host, also in metadata-only mode: that mode masks the service log,
not what the Go runtime prints at a crash. Treat the file like the state
directory when you share it.

A start the service refuses is reported with one event naming the check that
refused it: 20 wrong account, 21 the account is an administrator, 22 wrong
privileges, 23 not a restricted service, 24/25 a debug variable that would
leak, 26/27/28 the collector's folder in ProgramData, its `state` or its
`logs` folder is missing or has wrong rights, 29 the settings file `collector.env` is refused, 30 a development
variable on a release build. Windows then starts the service again by the
installed recovery settings: after 5 seconds, then 30 seconds, then every 5
minutes (the count resets after a day), with one event per refusal. This
goes on until the cause is fixed: run `meiscope-collector service prepare`
as an administrator, which makes what is missing and says what else is
wrong. (An event that repeats within one running process is written at most
once an hour.)

While it runs: 41 says the local status address is in use or kept by Windows,
42 that the address in `MEISCOPE_HEALTH_ADDR` is not an address of this
machine or its name cannot be looked up. The renewal clock writes event 12
when, by this machine's clock, the certificate has expired at the start
(nothing is collected, the service checks every minute and goes on by
itself), and event 14 when the clock is right again and the certificate has
not ended. A stop that takes longer than 20 seconds is event 3 (a warning):
the service is ended, what it had saved is complete, and it still reports
exit code 0 to Windows, so monitoring should watch for event 3. The
installer's own events are 50 to 54, including 53/54 for what
`DELETESTATE=1` deleted or could not delete.

The collector's folder in ProgramData is created where only administrators
can write; whoever changes its rights must keep that true, because
`service prepare` and every start check them and refuse a writable folder
(event 26).

## Network

Outbound HTTPS to the core only, on the port in `MEISCOPE_CORE_URL`: for
Meiscope's service that is **TCP 8443** to `collector.meiscope.cloud`
(`MEISCOPE_CORE_URL=https://collector.meiscope.cloud:8443`), not 443. A
self-hosted core uses the port in its own URL (443 when the URL has none).

For Meiscope's service, two more things decide whether the connection gets
through:

- **IPv4 only.** Port 8443 is served on the service's public IPv4 address
  only, never on IPv6, so the collector host needs an outbound IPv4 route.
- **Approved source addresses only.** Port 8443 accepts connections only from
  the public source addresses filed with an approved collector request (from
  the moment its enrolment code is issued, while the collector is enrolled or
  active). Give the address your traffic leaves from, after any NAT or proxy.
  The core's firewall picks up a change within about a minute. From any other
  address the connection times out; it is not refused with an error.

No inbound ports are required; the
health endpoint listens on loopback by default. Behind a proxy, see
"Proxy" below. The only optional listener is the log-push receiver, which is
off by default (see "Log-push receiver").

## Credentials

Credentials (the Fleet API token, the Cert Spotter key, the proxy login, the
buffer key) are read from an age-encrypted file; the process environment is
not a credential source in release builds.

The file is `credentials.age` in the state directory
(`/var/lib/meiscope-collector`), and its key, the collector's keystore, is
`credentials-key.txt` beside it. No setting is needed. In a root shell
(`sudo -s`):

```sh
set -a; . /etc/meiscope-collector/collector.env; set +a
meiscope-collector credential init                    # creates the key
meiscope-collector credential set fleet_api_token     # asks for the value
head -c 32 /dev/urandom | base64 | meiscope-collector credential set buffer_key
meiscope-collector credential list                    # names only, never values
meiscope-collector credential delete fleet_api_token  # removes one
systemctl restart meiscope-collector                  # after the first "credential set"
```

The first line loads the settings of the service: a command started with `sudo`
does not see them. `credential set` and `credential delete` print the file they
changed.

To keep the two files elsewhere, set both `MEISCOPE_CREDENTIAL_FILE` and
`MEISCOPE_CREDENTIAL_KEY_FILE` in `/etc/meiscope-collector/collector.env`. The
files in the state directory are then not read. The packaged service runs under a
user that systemd picks, and the state directory is the only place whose files
belong to this user; in a directory of another user it cannot read them.

With both files in one directory the encryption helps only when the credential
file is copied alone. Whoever can read the directory, as root can, has both. The
same holds for the private key of the collector, which is there too.

An image of the memory after a crash (core dump) would hold these values. On
Linux the program therefore asks the kernel not to write one, for the service,
for every command and in a container. The packaged service also has
`LimitCORE=0`; for a container `docker run --ulimit core=0` does the same. A
crash reporter of the system, such as apport or systemd-coredump, has rules of
its own: if you use one, check what it keeps.

Run as root, `credential init`, `credential set` and `enrol` give each file
they write to the user that owns the directory, so the service can read it. In
a directory that another user owns they refuse a link, a pipe, a file with a
second name (hard link) or a file of a third user, and a link on the way to
it: the message names the file. A credential file that an older version left
as root's is put right by the next `credential set`; for such a key file run
`chown -h --reference=. credentials-key.txt` in that directory once.

Two commands that change the credential file at the same time wait for each
other, for up to 10 seconds; then the second one stops with "in use by another
process" and changes nothing. They use the file `credentials.lock` beside the
credential file. It is empty and stays there: do not delete it while the
collector runs.
The file `identity.lock` in the state directory does the same for `enrol` and the renewal
of the certificate. If one of these is interrupted, for example by a power
loss, a temporary file with the new private key can stay behind, readable by
the collector and root only: the next start of the service removes it.

Some names are kept for the collector's own secrets: `buffer_key` (and the
name in `MEISCOPE_BUFFER_KEY_REF`), `hostname_key`, `hostname_key_previous`,
`signin_mark_key`, `vault_secret_id` and `vault_client_secret`. No adapter,
proxy, CT or receiver setting can use one of them as its credential, and
`credential delete` refuses the first four, because data that waits on the
host cannot be read without its key. `credential set` refuses
`hostname_key`, `hostname_key_previous` and `signin_mark_key`: only the
collector itself writes them. A command that does not see
`MEISCOPE_BUFFER_KEY_REF` (the lines above load it from `collector.env`)
cannot know another name of the buffer key. `credential delete` then refuses
every value that has the form of one, 32 bytes in base64, and says how to go
on.

If the credential file "cannot be decrypted with the identity file", put both
files back from the same backup. Without a backup, start again: move both files
away, run `credential init`, and store the credentials again. Data that waits on
the host under the old `buffer_key` is then lost. If this collector was set up
for metadata-only mode, or that setup was interrupted, its hostname key may be
lost too: do not start the service before `privacy init` has worked. It finishes
a setup that was never finished, takes the key from the state directory when a
copy is there, and otherwise names the way on. A collector that was never set up
for the mode needs neither.

Keep the identity file and the credential file apart in backups. The values
never appear in arguments, logs or errors. Typed at a terminal, the value is
not shown (`credential set` asks for it), and lines pasted after the first are
dropped. Some terminals, for example Git Bash on Windows, hand the input on as
a pipe: the collector then cannot ask, and the terminal may show the value.
If the collector is killed while it asks (SIGKILL, SIGABRT), the terminal may
go on not showing what you type: enter `stty echo`.

Every command that works with credentials or the network refuses to start
while `GODEBUG` contains `http2debug`, because that setting writes request
headers to the log. A release build refuses to start
when `MEISCOPE_DEV_CREDENTIAL_*` variables are set; development builds
(`task build:dev`, tag `devcredentials`) accept them.

Credentials can also come from a vault: HashiCorp Vault or OpenBao with an
AppRole, or Azure Key Vault with a managed identity or a client secret.
`credential vault use FILE` installs a setup file that names the vault and
which credentials come from it (the file holds no secret); it reads every
listed credential before it writes anything. `credential check [NAME...]
[--json]` signs in once, reads each listed name, drops the values, says
whether the sign-in may do more than read, and ends with 0 only when
everything works. `credential list` and `GET /status` show where each
credential comes from. `credential vault off --yes` removes the setup. A
name the setup lists cannot also be changed with `credential set`. A
separate page on the setup file is planned; until then the fields are those
of `internal/vault/config.go`.

Set both variables or neither: with only one of them every command that
needs credentials stops with an error. A credential file that does not exist
is an error too, not an empty one: only `credential set` creates it.

## Local buffer

Set `MEISCOPE_BUFFER_DIR` (and the `buffer_key` credential) so adapter
observations survive a core outage: they are kept encrypted for 72 hours and
replayed in order (docs/adapters.md). Observations that the core has switched
off are kept there too, without that time limit, until its switch is on. Only
one process can use the directory at a time: a second one stops with "in use by
the collector service or another command". Remove its lock file `data.lock` only
while no collector process runs. The directory must be on a local file system,
not on a network share. Before you unset the variable or install an older
version, read the limits in docs/adapters.md, "When the core has store and file
observations switched off": observations can stay unsent or be lost.

**Free space.** Give the directory room for the buffer (up to 512 MiB, and up to
64 MiB of files that could not be read) and for what must stay free: 5 percent of
the disk, at least 128 MiB and at most 512 MiB. On a volume below 512 MiB a
quarter of it stays free, so a volume of 100 MiB holds up to 75 MiB of
observations. Below that limit nothing new is taken, and the adapters read the
same data again later; what waits is still sent, also when the disk is full. On
Btrfs, ZFS, APFS and other copy-on-write file systems sending stops when the disk
is completely full, and goes on when there is space.

The running service keeps a file `renewal.reserve` (1 MiB, or down to 384 KiB when
there is no room for more) in its state directory. It is deleted directly before a
renewed certificate is stored and written again afterwards, so a full disk does
not stop the renewal. If another program takes the space in that moment, or a
copy-on-write file system does not free it at once, the present certificate stays
in use and the renewal is tried again. Do not delete the file; if it cannot be
written, the service logs that once and tries again within an hour.

## Proxy

`HTTPS_PROXY`/`NO_PROXY` are honoured for calls to the core, to the Certificate
Transparency services and by the adapters; `MEISCOPE_PROXY_URL` (an http or https
proxy URL without user information) overrides them, `MEISCOPE_NO_PROXY` lists the
hosts that are called directly, and
`MEISCOPE_PROXY_CREDENTIAL` names the credential holding `user:password` for
proxy authentication. `MEISCOPE_CA_BUNDLE` adds trusted roots for those
calls (for `enrol` it replaces the built-in bundle instead, see "Enrolment"),
but not for an enrolled collector's calls to the core, nor for Certificate
Transparency. If your proxy replaces the certificates of the sites behind it,
exempt the Certificate Transparency services there, or list them in
`MEISCOPE_NO_PROXY` and let the collector reach them directly
([ct.md](ct.md) names them). The certificate of an `https://` proxy itself is
checked with the same roots, so for Certificate Transparency such a proxy needs a
certificate that this host trusts without `MEISCOPE_CA_BUNDLE`.

## Log-push receiver (optional, off by default)

For pipelines that push osquery results (Fluent Bit, Logstash, osquery's TLS
logger) instead of writing files, `meiscope-collector receiver run` accepts
POSTs and spools them for the osquery adapter's log-sink mode. It is the only
listener that accepts data (the separate `/healthz` endpoint only reports
liveness), so it is locked down:

| Setting | Meaning |
|---|---|
| `MEISCOPE_RECEIVER_ENABLED=true` | required; the default is off and the command refuses to run |
| `MEISCOPE_RECEIVER_ADDR=127.0.0.1:9100` | an IP literal that is loopback or private (10/8, 172.16/12, 192.168/16, fc00::/7). `0.0.0.0`, `::`, public, link-local (including 169.254.169.254) and 100.64.0.0/10 addresses are rejected when the configuration loads |
| `MEISCOPE_RECEIVER_DIR` | spool directory (mode 0600 files) |
| `MEISCOPE_RECEIVER_TOKEN_REF` | credential reference of the bearer token; every request needs `Authorization: Bearer ...` |
| `MEISCOPE_RECEIVER_RATE` | authenticated requests per second (default 5, burst 10). The token is checked first, so unauthenticated requests (401) never use up the limit |
| `MEISCOPE_RECEIVER_MAX_SPOOL_BYTES` | the most the spool files (`push-*.jsonl`) may hold together (default 1073741824, 1 GiB; at least 1048576). A push that would pass it is refused with 507 and `Retry-After`, and the error says how full the spool is. The osquery adapter reads the spool but does not delete it: remove or rotate files it has read |

The receiver speaks plain HTTP. Put a customer-controlled TLS terminator
(nginx, HAProxy, a service mesh sidecar) in front of it whenever the pipeline
is not on the same host, and restrict who can reach it with the network
firewall. Mutual TLS, if wanted, is enforced by that terminator; the
receiver itself always requires the bearer token. Requests above 1 MiB are
refused (413), more than 1000 events per request or events above 512 KiB are
refused, and pushed content is parsed only as data: events must be osquery
result events of the Meiscope pack's queries and are stored as JSON lines.
Binding to a non-private address is not supported; ask before changing that.

**Changing the token.** The receiver keeps the bearer token in memory for up
to one minute. Until then the old token is still accepted and the new one is
refused with 401, and some senders do not repeat a push after a 401. So:

1. store the new token with `credential set`,
2. wait one minute,
3. change the token in the sender at once: from now on the old one is refused.

To lose no push at all, stop the sender before step 1 and start it after
step 3.

If the old token has leaked, restart the receiver right after step 1: the old
token then ends at once.

If the token cannot be read, pushes are refused with 503. The log says why,
and the credential is read again 15 seconds later.

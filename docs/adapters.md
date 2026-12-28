# Adapters

An adapter reads certificate data from a system the customer already runs
(osquery or Fleet, a cloud API, a scanner export) and maps it to observations
with `method: adapter`. Adapters use what is already deployed instead of
adding an endpoint agent.

Rules for every adapter:

- It only reads. It never scans networks, probes ports or connects to hosts
  other than the one system it is configured for. Network probing belongs to
  the probe plugins under ScanPolicy, not here.
- Credentials are named by reference in the configuration and resolved just
  in time through `credential.Source` (the age-encrypted `FileSource`; see
  docs/install.md; the environment source exists only in `devcredentials`
  builds). A value is a `credential.Secret`,
  which never prints. Settings may not hold credentials: `Config.Check`
  rejects setting names like `token`/`password` and values shaped like keys
  or bearer tokens, and its errors never repeat the value.
- No credential or key material reaches a log, an error, an observation or a
  fixture. `adapter.Redact` and `adapter.FindSecrets` help; a test greps all
  fixtures and packs for secret patterns.
- Every adapter ships redacted fixtures under `testdata/adapters/<name>/`
  (synthetic host names such as `web01.example.test` only) and a README there
  that says which are recorded and which are hand-made.

## The interface

```go
type Adapter interface {
    Describe() Description
    Validate(cfg Config) error                              // no I/O
    Sync(ctx context.Context, cfg Config, since Cursor) (Result, error)
}
```

`Sync` returns observations and the new `Cursor` (an opaque string; use
`adapter.EncodeCursor`/`DecodeCursor` for JSON state). It must be
deterministic for the same inputs and cursor. Register the adapter in
`init()` with `adapter.Register(name, factory)`; a factory gets an
`adapter.Env` (proxy-aware `HTTP` client, `Creds`, `Clock`, `Log`) and the
command imports the package for its side effect (`cmd/meiscope-collector/adapter.go`).

### Configuration

```json
[{"name": "fleet-prod", "adapter": "osquery",
  "settings": {"mode": "fleet", "url": "https://fleet.example.test"},
  "credentials": {"api_token": "fleet_api_token"}}]
```

`credentials` maps a purpose to a `credential.Source` reference
(`^[a-z][a-z0-9_]{0,63}$`). Read it with `cfg.Credential(ctx, env.Creds, "api_token")`.

### Helpers

| Need | Helper |
|---|---|
| Paged APIs | `adapter.Paginate` (page cap, repeated-token guard, context aware) |
| Rate limits | `adapter.NewLimiter(clock, perSecond)` |
| Delta since last run | the cursor; `adapter.CursorStore` persists it |
| Retries | `internal/retry` (`Retry-After`, backoff) as in the Fleet client |
| Tests without the network | `adapter/fixture.Load(dir)` is an `http.RoundTripper` replaying recorded exchanges |
| Secrets in text | `adapter.Redact`, `adapter.LooksSecret`, `adapter.FindSecrets` |

### Cursor discipline

`adapter.RunOnce` hands the observations to the sink (the durable buffer, or
the submit client) and only then stores the cursor. If either step fails the
same delta is read again next run; the core de-duplicates. The cursor also
stays when the sink answers `submit.ErrWithheld`, which is not an error: the
core has these observations switched off (below), and the same delta is offered
again each run until it takes them.

### Mapping observations

`api/collector.yaml` is the core's contract, vendored byte for byte
(currently 0.10.1); the core owns it. Certificate stores and files are not
network endpoints, so the osquery adapter needs the target kinds `store` and
`file` and the `adapter` evidence object. These were proposed in
`api/proposed/collector-0.5.0-proposed.yaml` (additive; the new objects are
open, with no `additionalProperties: false`), and the core adopted them in
its 0.9.0 contract. `task contract:proposal` now runs oasdiff from that
proposal to the vendored contract and fails if the core's contract drops or
narrows anything the proposal defines, a removed field included. oasdiff does
not report an object that becomes closed (`additionalProperties: false`);
`TestAdoptedFieldsAreReviewed` in `internal/submit/contract_test.go` fails on
that once the file is vendored.

**A core older than 0.9.0 rejects these fields.** The core's ingest refuses
unknown fields (the contract closes Observation, Target and CTEntry with
`additionalProperties: false`), so before 0.9.0 a store or file
observation fails the whole submission. The collector therefore still keeps
everything behind `MEISCOPE_FEATURE_LOCAL_STORE_V1` (off by default): with it
off an adapter emits nothing an older core would reject, and logs and
counts what it skipped (`skipped_feature_disabled`); with it on it emits the
proposed shape. A core with contract 0.9.0 or later has its own switch for
them, off by default: turn the collector's on only after the core's
([osquery.md](osquery.md), "The feature flag").

Only public certificate data and file metadata may be carried. A guard test
(`internal/submit/contract_test.go`) rejects key-shaped property names,
patterns and examples in both contract files and pins the exact set of new
fields. Test every mapping against `submittest.NewProposedCore()` (the
proposal) and, for what is emitted by default, `submittest.NewCore()` (the
vendored contract).

### Contract drift

`task contract:diff CORE=<path to the core's collector.yaml>`
compares the vendored file with the core's, lists the changes with oasdiff,
and runs the tests that send the collector's output (CT poller, probe-style
shapes, owned domains, batching) to the fake core validating against the
core's file (`MEISCOPE_CONTRACT`). `STRICT=1` also fails on any difference.
Real-core ingestion is left to the Phase 0 integration step.

## Azure, Entra ID and Defender

`azure_key_vault`, `azure_app_service`, `azure_app_gateway`, `entra_id` and
`defender_tvm` are described in [azure.md](azure.md). The first four emit
`cloud_resource` targets, a PROPOSAL in
`api/proposed/collector-0.11.0-proposed.yaml` (additive over 0.10.1), kept
behind `MEISCOPE_FEATURE_CLOUD_RESOURCE_V1` (off by default); test them
against `submittest.NewCloudProposedCore()`.

## Running adapters

```
meiscope-collector adapter list
meiscope-collector adapter run --config adapters.json [--every 24h] [NAME...]
meiscope-collector adapter pack [--format osquery|fleet] [--query NAME] [--max-file-bytes N] [--max-files N]
```

**Packaged installs (deb, rpm), this release:** `adapter run` cannot submit
to the core from a host where the collector runs as the packaged service,
because only the service's own user can read the identity
([install.md](install.md), "Running an enrolled collector"). Use it there as
a dry run. Running adapters inside the enrolled service is planned.

Without `MEISCOPE_CORE_URL` the run is a dry run: the observation batch goes to
stdout and cursors are not saved. When there is a state directory
(`MEISCOPE_STATE_DIR`), a dry run must be able to read it too; on a packaged
install run it as root. With `MEISCOPE_CORE_URL`, observations go through the local
buffer when `MEISCOPE_BUFFER_DIR` is set (recommended), else straight to the core.

On an enrolled host (an identity in `MEISCOPE_STATE_DIR`, docs/install.md)
the connection to the core is the one `run` uses: the collector certificate
is presented and only the CA bundle pinned at enrolment is trusted. Without
an identity, a release package does not submit: with `MEISCOPE_CORE_URL` set
`adapter run` stops before any network call and says to run
`meiscope-collector enrol`, or to unset `MEISCOPE_CORE_URL` for a dry run.
A state directory that cannot be read is an error too, not "not enrolled"
(on a packaged install only root and the service's user can read it). Only
a development build (`-tags devcredentials`) calls the core without an
identity: no client certificate, the core's certificate checked against the
system roots and `MEISCOPE_CA_BUNDLE`, and a warning that says so
(docs/install.md, "Running an enrolled collector"). The adapters' own API
calls are not affected either way. Prefer one run per interval from a
scheduler to a long-lived `--every`, which takes a renewed certificate only
when the core answers 401 or its own has expired (docs/install.md).

| Variable | Meaning |
|---|---|
| `MEISCOPE_CORE_URL` | https URL of the core |
| `MEISCOPE_FEATURE_LOCAL_STORE_V1` | `true` enables store and file observations; default off. Set it only after the core's own switch for them is on (contract 0.9.0 or later, off by default there too): until then the core rejects each one, and the collector keeps it or reads it again and sends it once that switch is on ([below](#when-the-core-has-store-and-file-observations-switched-off)) |
| `MEISCOPE_FEATURE_CLOUD_RESOURCE_V1` | `true` enables cloud_resource observations (proposed contract 0.11.0); default off |
| `MEISCOPE_CREDENTIAL_FILE`, `MEISCOPE_CREDENTIAL_KEY_FILE` | the age-encrypted credential file and its key, when they are not `credentials.age` and `credentials-key.txt` in the state directory |
| `MEISCOPE_BUFFER_DIR` | directory of the local buffer |
| `MEISCOPE_BUFFER_KEY_REF` | credential reference of the buffer key (default `buffer_key`; 32 bytes, base64) |
| `MEISCOPE_ADAPTER_STATE_FILE` | where adapter cursors are kept |
| `MEISCOPE_PROXY_URL`, `MEISCOPE_NO_PROXY`, `MEISCOPE_PROXY_CREDENTIAL`, `MEISCOPE_CA_BUNDLE` | egress (below) |

The command is a local runner. Start it from a scheduler at the interval you
need, or let it repeat with `--every`.

## Local buffer

When the core is unreachable, observations stay in `MEISCOPE_BUFFER_DIR` for
up to 72 hours, encrypted with AES-256-GCM (place and sequence number as
additional data, so records cannot be reordered or swapped). They are in
segment files of up to 16 MiB (`main/<number>.seg`; larger only for a single
larger observation); a file is deleted when the core has everything in it. The
size of all files together is bounded (512 MiB by default); at the bound `Enqueue` fails with `ErrFull`, the adapter
does not advance its cursor, and the same data is read again once space is
free. After a restart the buffer replays only what the core has not accepted,
in the order it was written, at most 1000 observations per request, using the
submit client's retries and backoff. A batch is acknowledged on disk right after
the core accepts it; a crash in the instant between the core's answer and that
write resends one batch, which the core counts as duplicates. Observations the
core rejects individually are acknowledged, since resending cannot succeed, with
one exception, described next.

**One directory for one collector.** What waits belongs to the collector that read
it, together with its cursors (`MEISCOPE_ADAPTER_STATE_FILE`). Another collector
that uses the same directory by mistake stops with "the buffer holds observations
of another collector identity", and sends and changes nothing. A collector that is
registered again keeps its id and goes on. If the privacy mode or the key for host
names was changed, the next run drops what still waits from before, logs how much,
and reads every source again from the beginning.

Each cycle logs `collector heartbeat` with `buffer_depth`, `buffer_held` and
`buffer_expired`; the version is in every log line.

### When the disk is nearly full

The buffer takes nothing new when less than 5 percent of its disk is free, at
least 128 MiB and at most 512 MiB. On a volume below 512 MiB, such as a small
container volume, it is a quarter of the volume. The adapter run then stops
with "the disk is nearly full", the adapter does not advance its cursor, and
the same data is read again once there is space. What waits is still sent, also
on a disk that is completely full: for that the buffer keeps a small file,
`reserve`, whose place on the disk it uses for the next position. Leave that
file where it is. On Btrfs, ZFS, APFS and other copy-on-write file systems
sending stops when the disk is completely full, and goes on when there is space;
nothing is lost. Where the system does not say how much space is free, the
buffer takes data without this check and logs one warning.

### Damaged files, other versions and a new key

- **Damage costs only what it hit.** A record that cannot be read is skipped,
  logged as an error, and the others are sent. A segment that cannot be read at
  all moves to `unreadable/` in the buffer directory, where at most 64 MiB stay
  for at most 72 hours. A record cut off by a crash or a power loss had not been
  confirmed to the adapter: the adapter reads it again. It is logged as a
  warning only, because the collector cannot see whether it was confirmed; that
  would take storage that loses synced data. A file cut exactly between two
  records cannot be recognised at all.
- **Links are refused.** `main`, `main.held` and `unreadable` must be real
  directories. To keep the buffer on another disk, set `MEISCOPE_BUFFER_DIR`.
- **On Windows** a power loss within seconds after a write can lose
  observations that were confirmed. The collector writes the file and its
  directory out, but Windows does not promise that a new file name is on the
  disk then.
- **A file of another version is refused.** `buffer.log` and `held.log` of
  versions up to 0.4, and files with a format number this version does not know,
  stop the command with a message that names the file. Nothing is read, changed
  or sent. Move the file away, or install the version that wrote it.
- **A new `buffer_key` does not open old files.** The command then stops with
  "wrong buffer key" and changes nothing. To change the key, first run the
  adapters until `buffer_depth` and `buffer_held` are 0. If they cannot get to 0
  (the core has observations switched off), or the old key is lost, move the
  directories `main`, `main.held` and `unreadable` away before the next run: what
  is in them is not sent, and the adapters' cursors are already past it. With the
  old key in place again, they can be put back into an empty buffer directory.

### When the core has store and file observations switched off

The core has its own switch for local-store observations (store and file
targets, adapter evidence). While it is off the core rejects each of them with
`invalid_target` and a message that starts with `local_store_disabled:`. That
says nothing about the observation, so the collector keeps it
(`submit.Rejection.Withheld`; every other rejection is final, also one with that
message for another kind of observation) and sends it once the switch is on.
Nothing has to be restarted, reset or deleted for that.

| | With `MEISCOPE_BUFFER_DIR` | Without |
|---|---|---|
| Observations the core refused | move to `main.held/` in the buffer directory, encrypted like the buffer | are not kept: the adapter's cursor is not advanced, so they are read again |
| What the adapters read after that | is not taken while any are held: the cursor is not advanced | the same |
| Attempts | each cycle offers the core the oldest held one, alone; when the core takes it, the rest follow and the adapters go on in the same cycle | a process running with `--every` offers one per instance and cycle; a new process first sends the whole delta once |
| Other observations | are sent as usual | are sent as usual |

An answer that rejects an observation twice, or one that was not in the request,
is an error: nothing is acknowledged, moved or deleted because of it, and the
batch is sent again in the next cycle.

Limits: held observations do not expire after 72 hours, because they wait for a
decision and not for the core to come back. They do not count against the
buffer's size bound either. Since nothing is added while some are held,
`main.held/` normally holds at most what the buffer held when the core first
refused (512 MiB by default). It has a bound of its own, twice the buffer's; if
it were reached, the flush would fail with an error in each cycle. What could not
be moved, and everything behind it, would then wait in the buffer, where it
expires after 72 hours. A crash
while observations are being moved or sent can send some twice; they are
identical, and the core counts them as duplicates (same target, method and
`observed_at`).

- Unsetting `MEISCOPE_BUFFER_DIR` leaves held observations unsent, without a
  warning, until it is set to the same directory again.
- Version 0.4 and older do not know these files and ignore them. What waits is
  not sent until this version runs again.
- Only one process can use the buffer directory at a time. A second
  `adapter run` with the same directory stops at once with "in use by the
  collector service or another command" and sends nothing. The lock is
  the file `data.lock` in that directory. It stays there when nobody holds it,
  and it is free again when the process ends, also after a crash. Remove a
  lock file only while no collector process runs, and only if the collector
  names it in an error. The directory must be on a local file system; network
  file systems such as NFS or SMB are not supported. Version
  0.4 and older do not know the lock, so do not run one beside this version.

What stays with the adapter is only as safe as its source: keep the osquery logs
and the log-push receiver's spool files until the switch is on, and expect
Fleet to report only each host's latest result. The spool's own limit still
applies while its files wait.

In the logs: one warning when the core is first seen to have them switched off
and one line when it no longer has them switched off. With a buffer that also
holds across runs; without one, each new process warns once. In every cycle, `buffer_held` in
`collector heartbeat` and `withheld` in `adapter run` and `adapter run totals`
show the state. `GET /status` does not: it belongs to `run`, which runs no
adapters.

## Egress and proxies

The collector's HTTP client (`internal/egress`) honours `HTTPS_PROXY`/`NO_PROXY`
or an explicit `MEISCOPE_PROXY_URL` (`http://` or `https://` proxy, CONNECT
tunnel, `MEISCOPE_NO_PROXY` for bypass). A proxy URL with user information is
refused, since it would leak into logs. Proxy authentication comes only from the
credential source: set `MEISCOPE_PROXY_CREDENTIAL` to a reference whose value is
`user:password`; it is read for each CONNECT and sent only in
`Proxy-Authorization`. `MEISCOPE_CA_BUNDLE` adds trusted roots (a TLS-inspecting
proxy; in a development build, a private core CA on a host that is not enrolled); for `enrol` it
replaces the built-in Meiscope CA bundle instead (docs/install.md,
"Enrolment"), and on an enrolled host it is not used for the core at all. No adapter client follows HTTP
redirects: a 3xx answer is an error naming the status and target host, so an
API token is never replayed to another URL; configure the final URL.

# meiscope-collector, next version

This file is renamed to the version at its release.

## What you need to change

- **Check the two credential settings before you upgrade.** With only one of
  `MEISCOPE_CREDENTIAL_FILE` and `MEISCOPE_CREDENTIAL_KEY_FILE` set, the
  service no longer starts, also when no credential is in use: set both or
  neither. With both set and nothing stored yet, the service starts, but Cert
  Spotter is no longer asked; certificate transparency goes on with crt.sh
  only. Store a credential with `credential set`, or remove both settings.
- **A credential file in the state directory is now used without a setting.** If
  `credentials.age` is there and you removed the two settings to stop using it,
  move the file away.
- **Run a dry run on an installed collector as root.** `adapter run`,
  `ct-poll`, `ct-baseline` and `receiver run` now stop when there is a state
  directory that they cannot read, also when they send nothing. Without a state
  directory nothing changes.
- **Stop every collector process before you enrol again**, also other containers
  that use the same volume. `enrol` now refuses to work beside a running one;
  its code is not used then.
- **A collector now scans a private address only when it is listed in
  `MEISCOPE_INTERNAL_ALLOW`.** Without the setting no private address is
  scanned, in any scan. List the private addresses and blocks you scan
  there; put devices that must never be contacted in `MEISCOPE_INTERNAL_DENY`
  ("A local allow list" in docs/install.md).
- **Check that the service can read its credential file.** An enrolled collector
  whose credential file is there but cannot be read, for example because its key
  file is lost, now collects and sends nothing: the file may hold a key that asks
  for metadata-only mode. The certificate is still renewed. Put both files back,
  or move both away and store the credentials again. A collector on which the
  setup of metadata-only mode was begun needs that setup again before it starts. Without a credential file nothing
  changes. The collector also looks at `credentials.age` in the state directory
  when the settings name another file.
- **Certificate Transparency now uses the proxy in `MEISCOPE_PROXY_URL`.** Until
  now `run`, `ct-poll` and `ct-baseline` called these services directly, or
  through `HTTPS_PROXY`. Let the proxy pass the services named in docs/ct.md, or
  list them in `MEISCOPE_NO_PROXY` to go on calling them directly.
  `MEISCOPE_CA_BUNDLE` is not used for them. A user name or password in
  `MEISCOPE_PROXY_URL` or `HTTPS_PROXY` is refused here too; use `MEISCOPE_PROXY_CREDENTIAL`.

## Changes

- The service looks at least once an hour whether its certificate must be renewed.
  A corrected clock or a host that stood still no longer makes a renewal late. A
  clock that is past the end of the certificate for less than an hour, while the
  service is running, no longer stops the collector. A service that starts with
  such a clock calls nothing and goes on by itself when the clock is corrected.
- `enrol` has the new option `--core-url`, which can take the place of the setting
  `MEISCOPE_CORE_URL`. When both name different cores, `enrol` stops before the
  code is used.
- `enrol` and the renewal of the certificate write the identity under a lock,
  the file `identity.lock` in the state directory. It is empty and stays
  there. `enrol` holds it from its last check until the identity is written;
  a second `enrol` at the same time stops before its code is used.
- The service and the commands that collect share a second lock,
  `privacy.lock`, on an enrolled host. While another command changes the setup of
  the collector, nothing is scanned or polled; `GET /status` then shows
  `"blocked": "state_directory_locked"` (docs/install.md, "Locks in the state
  directory"). The same happens on a state directory in which the service cannot
  write: until now it went on there until the next renewal.
- A temporary file with a new private key, which a power loss during `enrol`
  or a renewal can leave in the state directory, is removed at the next start
  of the service.
- The local buffer takes nothing new when its disk is nearly full, and still
  sends what waits, also on a full disk, except on copy-on-write file systems
  such as Btrfs and ZFS, where sending goes on when there is space
  (docs/adapters.md, "When the disk is nearly full"). The buffer directory has a
  new small file `reserve`.
- The service keeps a file `renewal.reserve` of 1 MiB, or less when there is no
  room for more (at least 384 KiB), in the state directory, so that a full disk
  does not stop the renewal of its certificate.
- The credential file no longer needs a setting: without one it is
  `credentials.age` in the state directory, with its key `credentials-key.txt`
  beside it. `credential set` and `credential delete` print the file they
  changed.
- A collector whose settings or `identity.pem` ask for metadata-only mode, which
  this version does not have, collects and sends nothing. `GET /status` then has
  `"blocked": "privacy_mode"` (docs/install.md). A renewal keeps the mark of this
  mode in `identity.pem`.
- The new command `privacy init` prepares metadata-only mode. In this version it
  only says that the mode is not available, and changes nothing. The same holds
  for `privacy rotate`, which replaces the key that host names are hashed with.
- The new command `privacy disable` ends metadata-only mode, or a setup of it that
  was not finished, and works in this version. `--delete-key` also deletes the
  hostname key; without a backup nobody can then look up the names that were sent
  with it (docs/install.md, "End metadata-only mode"). When the key is not found and
  no settings name another file, the command stops and says so; `--key-lost` goes on.
- The new command `privacy status` shows how a collector is set up for metadata-only
  mode, by key ids and never a key. It ends with exit code 1 when nothing would be
  collected, and when that cannot be told because `MEISCOPE_PRIVACY_MODE` is not
  visible to it. The new command `privacy export` writes the hostname key for your
  other collectors, to a new file or to standard output for a pipe. It refuses a
  terminal, a file and a socket as standard output, but behind a pipe it cannot see
  where the key ends up (docs/install.md). It needs a collector that is set up for the
  mode, which this version does not offer.
- Observations that wait in the local buffer from another privacy mode or with
  another hostname key are dropped by the next `adapter run`, which counts them in
  the log and reads every source again from the beginning. Before, the command
  stopped with an error.
- The local buffer belongs to the collector that filled it. `adapter run` of another
  collector that uses the same `MEISCOPE_BUFFER_DIR` while something waits there is
  refused: give each collector a directory of its own.
- `credential set` without a credential file and a key file says to run
  `credential init` first, and no longer to look for a backup.
- The files with the progress of CT polls and adapters belong to one privacy mode
  and key; a file of an earlier version is used on. After a change of either, the
  sources are read again from the beginning, and the log says so. The logs in
  `MEISCOPE_CT_LOGS` are the exception: "the CT logs in MEISCOPE_CT_LOGS are not
  read again: a certificate that was found only there before the change is not
  sent under its new name".
- `credential set` refuses `hostname_key` and `hostname_key_previous`, which are
  kept for keys of the collector itself.
- `GET /status` has the new field `privacy` with the `mode` in which observations
  are sent: `full` today, or `unknown` while nothing is sent because the mode is
  not known. Metadata-only mode is still not available in this version, and there
  is no setting that turns it on.
- Log lines about an adapter instance have `instance_number`, its place in the
  file, counted from 1. Errors in that file count the same way ("instance 2"; before,
  "entry 1").
- When the state directory cannot be read, `run`, `adapter run`, `ct-poll`,
  `ct-baseline` and `receiver run` stop with an error that no longer has its path.
- A refused scope is logged with the number of the target that is wrong, also when
  a target is listed twice or the mistake is in `names_by_ip`.
- What packages of Go write to standard error, such as the HTTP client about a
  server that breaks the protocol, is in the log like everything else.
- What Go itself reports about the local HTTP servers (`/healthz` and the
  receiver) is in the log in the format and with a level like everything else.
  Two warnings name the state directory in the new field `state_directory`
  instead of in their text.
- On Linux the collector asks the kernel not to write its memory to a file after
  a crash, because it holds keys and credentials. The packaged service also has
  `LimitCORE=0`. A crash reporter of the system can have rules of its own.
- `credential list` prints a stored name that is not a valid credential name
  in quotes, with its control characters escaped.
- This release has a Windows installer (MSI) for the first time. It is not
  signed: verify the download against the SHA-256 the release page shows, and
  at the install accept the unknown-publisher prompt (docs/install.md, "Install
  on Windows Server"). A paid signing certificate comes when a Windows-native
  customer asks for one. The MSI installs the collector as a native Windows
  service under the virtual account `NT SERVICE\MeiscopeCollector`, into
  `C:\Program Files\Meiscope Collector` only, on Windows Server 2022 and 2025;
  an update keeps the state, a downgrade is refused, and a failed update
  leaves the old version running. A plain removal keeps the state, the logs
  and the settings, so an older MSI can take over; `msiexec ... DELETESTATE=1`
  removes them too and says in the event log what stayed or could not be
  deleted. The new command `service remove-state` deletes the state directory
  of an installed service and says exactly what it removed; `--help` and
  unknown arguments never delete. `enrol` on Windows restarts the service and
  waits until it runs enrolled; it checks the service, the settings and an
  earlier enrolment before the one-time code is used, so a refusal never
  spends the code; it asks the address the service really listens on.
- A new setting `MEISCOPE_INTERNAL_DENY` lists addresses and blocks the
  collector never scans, whatever a signed scope says, checked for every
  scan; an unreadable line stops all scanning but not the renewal of the
  certificate, and `GET /status` shows `"blocked": "deny_line"`
  (docs/install.md). The probe also refuses more reserved address ranges
  (docs/probe.md).
- A new setting `MEISCOPE_INTERNAL_ALLOW` lists the private addresses and
  blocks the collector may scan; a private address not on it is refused, and
  without the setting no private address is scanned and `GET /status` shows
  `"internal_allow": "missing"`. An unreadable line does not stop the service:
  public targets still run, and `GET /status` shows
  `"internal_allow": "unreadable"` without `blocked`. When a run refuses
  private addresses the log offers a corrected line to paste (docs/install.md).
- The collector reads the core's data mode from the header
  `Meiscope-Data-Mode` on every answer, before anything is sent. When the core
  says `metadata_only` and this collector sends host names in clear, it stops
  sending and scanning, polls no CT logs, says so in `GET /status`
  (`"core_mode"`), and looks again on its own: a later `full` answer from the
  core lifts the stop by itself. An answer from a core too old to have the
  header also stops sending ("server too old"). The gate is asked again before
  every retry of a send, and `adapter run --every` asks it at the start of
  every cycle, so a bad first answer no longer wedges the command until a
  restart. Results of a stopped run are not kept unless a buffer is open; the
  collector offers them again on its next cycle or scan.
- The new command `privacy lookup` turns host names, paths and store names
  from a portal export back into their hashes, with the keys this collector
  holds: names go into a file or standard input, never onto the command line.
  At most 1,000 hashes per call and 1,000,000 lines per list; a credential
  file that cannot be read is named as that, never as "no key".
- The scan pacer books the per-network slot and the collector-wide slot in
  one step, so two starts in one network keep their distance also when the
  total gate delays one of them.
- The probe suite grew a no-route barrier (no probe test can reach a
  non-loopback address on either platform), an embedded TLS zoo for odd
  server stacks, hostile-certificate tests, and a seeded-estate recall gate
  that a release must pass at 100% (scripts/recall.sh). A Windows test
  failure under load was traced to a too-short lock wait and repaired.
- A signed order that asks for a search of address ranges (instead of an
  explicit target list) is checked and still refused: no search runs in this
  version. The collector checks its ranges, sizes and ports, and any violation
  refuses the order before anything is scanned; the refusal names the rule and
  the place, never an address, a host name or a port.

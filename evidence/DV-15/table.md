# DV-15 evidence

Branch `divya/local-deny`, commit `bed398c`.

| Point | Test | Scratch break | Plain `go test` |
|---|---|---|---|
| A. Range edges | `TestClassifyAddrReservedRangeEdges` (pkg/probe) | Changed each range's size once, e.g. `198.18.0.0/15`→`/14`, `fec0::/10`→`/16`, `2001::/32`→`/48`, `::/96`→`/64`, `192.0.0.0/24`→`/25`, `240.0.0.0/4`→`/5`, `2002::/16`→`/15`, `64:ff9b:1::/48`→`64:ff9b::/32`, `ff00::/8`→`/9` | Each broke its subtest, e.g. `198.17.255.255 is outside ... but refused` (`/15`→`/14`), `feff:... is inside ... but not refused` (`/10`→`/16`), `2001:0:ffff:... is inside ... but not refused` (`/32`→`/48`), `::1:0:0 is outside ... but refused` (`/96`→`/64`). With the sizes restored: pass. |
| B. Deny error text / doc pointer | `TestDenyErrorHidesTheEntry` (pkg/probe); `TestEnrolledInternalDenyUnreadable`, `TestEnrolledInternalDenyUnreadableInMetadataOnlyMode` (cmd) | Restored `raw` to `denyError` and `Error()` to `deny list entry %d %q: %s` | `TestDenyErrorHidesTheEntry` failed: `deny list entry 2 "zz-secret-host": ... names the entry itself`. With the fix: pass. The pointer fix in `docs/install.md` is a documentation change with no test. |
| C. Dial guard through `Probe` | `TestProbeDenyGuardAtDial` (pkg/probe) | Removed `ControlContext: p.dialGuard(addr)` from the dialer `Probe` builds | Failed: `err = <nil>, want ErrDenied`. With the guard: pass, zero connections. |
| D. One log line per target | `TestInternalDenyLogsOneLinePerTarget` (internal/runner) | Reverted the consolidation (made the address-refusal branch dead) | Failed: `3 'target not probed' lines, want 1`. With the fix: pass, one line with `count=3`. |

## Linter

- `golangci-lint run --new-from-rev=origin/main`: **not run** — the command requires approval and nobody is at the keyboard.
- `GOOS=windows golangci-lint run --new-from-rev=origin/main`: **not run** — same reason.
- `go vet ./...` (this system): clean (no output).
- `GOOS=windows go vet ./pkg/probe/ ./internal/runner/ ./cmd/meiscope-collector/`: clean (no output).

## Not done

- `golangci-lint` (this system and Windows): needs approval, not available here.
- Two pre-existing failures on this macOS host, unrelated to this change (both about the setgid bit):
  - `internal/identity` `TestCheckHandOverLeavesAnOwnerOnlyDirectoryAlone` — `mode drwx------ (<nil>), want it as it was`.
  - `cmd/meiscope-collector` `TestEnrolRefusesASharedStateDirectory` — `mode drwxrwx---, was drwxrwx---`.

# Contributing to meiscope-collector

Thank you for helping. This repository holds the collector of
Meiscope. Its source code is public so that you can read and check it; the
[licence](LICENSE) does not allow redistribution or changed versions. You may
prepare changes and send them to us as a pull request.

## Before you start

- Open an issue describing the change before large pull requests.
- Security problems go through [SECURITY.md](SECURITY.md), never a public issue.
- Every contributor signs the [Contributor Licence Agreement](CLA.md) once,
  before the first pull request is merged.

## Development

```sh
task doctor   # check the toolchain (Go 1.27.5, task, golangci-lint, gofumpt, nFPM)
task build
task test
task lint
```

`GOTOOLCHAIN=local` is expected; the Go version is pinned in `go.mod`.

## Rules

- Minimum code that solves the problem; tests come with the code.
- Format with `gofumpt`; `task lint` must be clean.
- Never add a probe that authenticates to a target; the TLS handshake stops
  after the server's Certificate message.
- Credentials are never written to disk in clear text, to logs or to
  observations. Private keys never leave the host and are never written to
  logs or observations.
- Changes to `api/collector.yaml` are additive only within `/v1`. A new request
  field goes into the core first. The collector sends it only after that core is
  live, because the core refuses unknown fields at enrolment and certificate
  renewal, and a failed renewal lets the collector's certificate run out.
- New dependencies: licence must be on the allow-list (MIT, BSD-2/3,
  Apache-2.0, MPL-2.0, ISC, Unlicense); justify the dependency in the pull
  request, add it to `NOTICE` where its licence requires, and run
  `task notices`.
- Every adapter ships with redacted recorded fixtures; every probe plugin ships
  with a TLS zoo target.

## Code written by AI agents

Parts of this code are written by AI agents and reviewed by people before they
are merged. Such commits carry a `Co-Authored-By` line. Every commit is signed
off under the Developer Certificate of Origin by UVAMAI.

## Pull requests

- Short-lived branches (`feat/...`, `fix/...`, `docs/...`). The title follows
  [Conventional Commits](https://www.conventionalcommits.org/), for example
  `feat(probe): add LDAP StartTLS plugin`. We merge with a merge commit.
- CI (`.github/workflows/pr.yml`) must be green.

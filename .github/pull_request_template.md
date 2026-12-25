## What changed and why

## How it was tested

<!-- Commands and results. Commit they ran on. -->

## Not tested

<!-- What was not run, and why. -->

## Meiscope CA bundle (only if `internal/cabundle/` changes)

<!-- docs/install.md, "The Meiscope CA bundle". Delete this section otherwise.
     The .sha256 pin changes in the same PR, so it catches accidents, not a
     bad PR: the host check below is the control. -->

- Certificates added or removed (subject and SHA-256 of each):
- SHA-256 of `meiscope-collector-ca.pem`:
- Copied from the service host by (name), date:
- **Second-person host check** by (name, not the author), date, and how: `sha256sum` of the file on the host matches the pin above:

## Checklist

- [ ] No secrets, keys, customer names or internal addresses
- [ ] Tests added or changed; each protection has a test that fails without it
- [ ] Documents say only what this version does
- [ ] Licence of each new dependency is on the allowed list

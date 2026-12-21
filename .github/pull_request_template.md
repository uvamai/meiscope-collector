## Agent

<!-- For PRs opened by an agent. A human contributor writes "n/a" here.
     Title starts with "[<Agent>]"; every commit ends with the trailer "Agent: <Name>". -->

- Name:
- Role and lane:
- Brain file:
- Answers (inbox message, date and time):

## Summary

<!-- What changed and why, in plain language. Cite the spec, work package or issue.
     For specified work, put the plan here too. -->

## Local CI

<!-- The commands you ran and what they printed (tests, lint, build, secret scan).
     While GitHub Actions is paused ("local-green" mode), this and a "Local CI"
     comment take the place of green checks. Say what you did not run, and why. -->

## Meiscope CA bundle (only if `internal/cabundle/` changes)

<!-- docs/install.md, "The Meiscope CA bundle". Delete this section otherwise.
     The .sha256 pin changes in the same PR, so it catches accidents, not a
     bad PR: the host check below is the control. -->

- Certificates added or removed (subject and SHA-256 of each):
- SHA-256 of `meiscope-collector-ca.pem`:
- Copied from the service host by (name), date:
- **Second-person host check** by (name, not the author), date, and how: `sha256sum` of the file on the host matches the pin above:

## Checklist

- [ ] No secrets, keys, tokens or passwords in the diff, the description or the logs
- [ ] Tests or fixtures added or updated with the change
- [ ] Docs updated if behaviour changed
- [ ] Conventional Commit title

## Learnings

<!-- What you learned or got wrong in this change, or "none".
     Agents: add the same lines to your brain file, §4. -->

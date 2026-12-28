# The probe

**Meiscope probes only the endpoints you list.** A signed scope names each endpoint (a host name or an IP address, a port, and optionally how TLS starts). The collector connects to exactly those endpoints and to nothing else. There are no address ranges and no port sweeps; a closed port is simply reported as `refused` or `timeout`.

## What one probe does

For each listed endpoint, and for each server name the scope gives for an IP endpoint (`names_by_ip`), the collector:

1. opens **one** TCP connection, after the scope's pacing allows it;
2. sends only the protocol's request to start TLS, if the protocol needs one: SMTP `EHLO` + `STARTTLS`, IMAP `STARTTLS`, POP3 `STLS`, the LDAP StartTLS extended operation, the RDP X.224 negotiation, the PostgreSQL or MySQL SSL request, or the SQL Server PRELOGIN. It never sends a user name, password, database name or query;
3. starts TLS and **stops straight after the server's certificate**. No client certificate, key exchange, Finished message or application data is ever sent;
4. reports one observation: `cert_seen` (with the certificate chain), `refused`, `timeout`, `reached` (connected, but no TLS) or `tls_failed`.

The safety model and its tests are listed at the top of [`pkg/probe/probe.go`](../pkg/probe/probe.go). Link-local, cloud metadata and reserved addresses are refused, both after DNS resolution and again at dial time. These reserved ranges are always refused as well: `100.64.0.0/10`, `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, `fec0::/10`, `2002::/16`, `2001::/32`, `64:ff9b:1::/48` and `::/96`. An IPv4 address written inside an IPv6 address is judged by the IPv4 address it carries: a NAT64 address (`64:ff9b::/96`) is refused when that address is private, loopback or always refused, and the IPv4-mapped form (`::ffff:10.x.x.x`) is that IPv4 address (a private one is private, not refused). A collector can also list its own addresses and blocks in `MEISCOPE_INTERNAL_DENY` ([install.md](install.md)); that list wins over a signed scope's allow and deny lists. With `MEISCOPE_INTERNAL_ALLOW` ([install.md](install.md)) the collector is allowed to scan only the listed private addresses and blocks: a private address not on that list is refused, and public addresses are not gated by it.

## The scope

The core signs each scope with Ed25519. The collector refuses a scope in any of these cases:

- it is unsigned, or signed by a key that was not pinned at enrolment (up to two keys are pinned, so the signing key can rotate);
- it is expired or not yet valid;
- it lacks an authorisation record;
- it is older than, or conflicts with, a version already accepted;
- it carries `cidrs`, `hosts` or `ports`, which are reserved and not supported in v1;
- it asks for a search of address ranges (a `search` with `ranges` and `ports`): the ranges, sizes and ports are checked, and the order is still refused, because no search runs in this version;
- any entry of its deny list is not an IP address, a CIDR, a DNS name or a DNS suffix (`.example.com` or `example.com`; both also deny subdomains). Wildcards (`*.example.com`), ranges, bracketed IPv6, ports, URLs and empty entries refuse the whole scope, so an exclusion is never silently ignored.

The policy in a scope sets:

- the connection rate and burst per /24 (IPv4) or /64 (IPv6);
- the connect timeout;
- the UTC scan windows;
- a deny list;
- the canary share, which runs first on a new scope version;
- dry run, which lists the targets and connects to nothing;
- the rescan interval: 5 minutes in the demo profile, 24 hours by default.

## Running it (development enrolment path)

Until enrolment with the core is available, the scope and the pinned keys come from files:

| Variable | Meaning |
|---|---|
| `MEISCOPE_SCOPE_FILE` | A signed scope `{"payload": …, "signature": …, "key_id": …}`, or `{"scopes": [ … ]}` as the core serves them. It is re-read every 5 s. |
| `MEISCOPE_SCOPE_KEYS` | The pinned scope-signing keys: `[{"key_id": "…", "public_key": "<base64 Ed25519>"}]`. Required when a scope file is set. |
| `MEISCOPE_SCOPE_STATE_FILE` | Remembers the accepted scope versions, so a replayed older scope is refused after a restart too. |
| `MEISCOPE_CORE_URL` | Leave it unset: observations are then written to standard output (a dry run). Release packages send observations to the core only from an enrolled host, which takes its scopes from the core and not from a file ([install.md](install.md)); with a scope file, this variable and no identity, `run` stops at start with an error. Only a development build (`-tags devcredentials`) submits to this URL from a host that is not enrolled, with a warning. |

```sh
meiscope-collector run
curl -X POST http://127.0.0.1:8090/pause    # stops all probing at once; open connections close
curl -X POST http://127.0.0.1:8090/resume
```

Pause takes effect at once: open connections are cancelled and no new one starts until resume.

`/pause` and `/resume` accept only loopback callers, whatever address the
listener binds: the caller's address and the `Host` header must both be
`localhost`, `127.0.0.1` or `[::1]`, and a browser's cross-site `Origin` is
refused (403). In the container image, which has no shell or curl, call them
from a helper container in the collector's network namespace:

```sh
docker run --rm --network container:meiscope-collector \
  curlimages/curl@sha256:<digest> -s -X POST http://127.0.0.1:8090/pause
```

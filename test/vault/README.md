# Vault reader against a real server

These tests run the collector's vault reader (`internal/vault`) against a real
OpenBao or HashiCorp Vault server, not in dev mode. They are built only with the
`vaultreal` tag and do nothing unless `MEISCOPE_VAULT_TEST` is set.

## OpenBao (CI and local)

```sh
task test:vault
# the same as: MEISCOPE_VAULT_TEST=openbao go test -tags vaultreal -count=1 -v ./test/vault/
```

Needs Docker. Each test starts its own OpenBao 2.7.4 (image pinned by digest in
`server_test.go`, at most two containers of 256 MB, removed at the end) with
raft storage, a throwaway CA made by the test, `init` with one key share,
`unseal` and an AppRole per test. Nothing is mounted from the host. The CI job
`vault` in `.github/workflows/pr.yml` runs this and fails when any case did not
pass (a skip counts as a failure there).

## HashiCorp Vault (only on your own machine)

HashiCorp Vault is never run in public CI and its image is never republished
by this project. To run the same tests against a Vault you run yourself:

1. Start Vault with a real listener and TLS (not `-dev`), for example raft
   storage and a certificate from your own test CA. Initialise and unseal it.
2. Put an admin token (root or one that may manage `sys/mounts`, `sys/auth`,
   `sys/policies/acl`, `auth/token/accessors` and `auth/token/lookup-accessor`)
   in a file only you can read: `umask 077; cat > /path/to/admin-token`.
   Do not put the token on the command line or in the environment.
3. Run:

   ```sh
   MEISCOPE_VAULT_TEST=external \
   MEISCOPE_VAULT_ADDR=https://vault.example.test:8200 \
   MEISCOPE_VAULT_CA_FILE=/path/to/ca.pem \
   MEISCOPE_VAULT_ADMIN_TOKEN_FILE=/path/to/admin-token \
   go test -tags vaultreal -count=1 -v ./test/vault/
   ```

4. Remove the token file afterwards; revoke the token if it was not the root.

Everything the tests create has a random prefix (`vtXXXXXX-`) and is removed
at the end. The token is read from the file and never printed. With an
external server these cases are skipped, because they need control of the
server: seal and unseal, a second node, the extra listeners (expired
certificate, plain HTTP, address by IP) and namespaces (Vault Enterprise).

## Cases

| Test | Case (design table) | Steps | Expected result |
|---|---|---|---|
| `TestKVOneAndTwo` | 1 | Read a KV 1 and a KV 2 field; write a new value; read again; ask for the version. | The admin's values; the new value at the next read; version 1 then 2; token lifetime 5 minutes; the certificate issuer is shown. |
| `TestNamespace` | 1 | A namespace with its own mounts and role (OpenBao). | The read works with the namespace in the setup. |
| `TestRefusalsAndRights` | 2 | A path outside the policy; the newest KV 2 version deleted; KV 2 read as KV 1 and the other way round; the rights call. | Refused (403); not-found (404), which is not "not configured"; an error for each wrong kv; no value, token or id in any error; rights: `read` on the listed path, `deny` on the other. |
| `TestSealAndUnseal` | 3 | Read; seal; read; unseal; read. | The read while sealed fails (server) and gives no old value; after unseal the same reader gives the current value. |
| `TestSecretIDs` | 4 | Destroy the secret id; sign in with it from a new reader with the same count file; again at once; set a new secret id; a role bound to another network. | The destroyed id is refused; the same value is not sent again at once; the new one is tried at once and works; the bound role is refused; the count file exists. |
| `TestConnectionRules` | 5 | Another CA; an expired certificate; the address by IP (not in the certificate); https on a plain listener; an `http://` address. | Each fails with class `tls` and its own reason; `http://` is refused when the reader is made; afterwards the role still signs in. |
| `TestTokenLife` | 6 | Read; revoke the token from outside; read; close the reader. | One new sign-in after the outside revoke and the read works; after close no token of the role is alive (checked by accessor). |
| `TestStandby` | 7 | A second raft node joins; the reader uses the standby. | If the standby redirects: refused (class `redirect`), the sign-in is not sent on. OpenBao 2.7.4 forwards instead: then the read through the standby works, and the log says the redirect case was not shown. |

Not covered here (see the design, section 12): lockout with real waiting times
over 20 minutes, two collectors on one role, the proxy, a packaged install with
systemd, the count file on a power-loss disk.

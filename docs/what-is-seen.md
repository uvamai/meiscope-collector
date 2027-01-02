# What the collector sees, and what it does not

> **DRAFT.** This page is not reviewed yet and is not linked from the other
> pages. The maintainers read and approve it before it is linked or quoted.

The collector finds certificates in the sources below, and only there. A
certificate that none of them can reach is not in your inventory. This page
says, per source, where that edge is, so that you can close the gap another
way (for example with an AD CS export or one more scan range).

| Source | Sees | Does not see |
|---|---|---|
| Network checks ([probe.md](probe.md)) | The certificate chain that a server presents on each address, port and server name of the signed scan scope, for TLS and the protocols that start TLS (SMTP, IMAP, POP3, LDAP, RDP, PostgreSQL, MySQL, SQL Server). | Addresses, ports or server names outside the scope; link-local, cloud metadata and reserved addresses, and what you deny yourself; a certificate a server shows only for a server name the scope does not give; client certificates; anything after the server's certificate (the check never logs in). A server that is down or does not speak TLS gives `timeout`, `refused`, `reached` or `tls_failed`, not a certificate. |
| Certificate Transparency ([ct.md](ct.md)) | Certificates that public CAs logged for your owned domains and their subdomains. | Certificates of a private CA, which are not logged; domains that are not in your owned domains. |
| AD CS export (uploaded in the portal) | The certificates your AD CS issued, as the export lists them. | Certificates of other CAs; what was issued after the export. |
| Operating-system stores and files through osquery ([osquery.md](osquery.md)), off by default | Certificates in the operating-system stores (on Windows every store, per-user stores included); certificate and keystore files in common application folders and folders you add, down to 4 folder levels. | Files outside those folders (no whole-drive walk); container file systems; what is inside a keystore file (only its path and file details are sent); whether a private key is present for a store certificate (reported as unknown); hosts without osquery. |
| Azure, Entra ID and Microsoft Defender ([azure.md](azure.md)), off by default | Certificates that these services hold, where a certificate is bound, and the ID and expiry date of Entra app passwords. | Key objects; PKCS#12 secrets (reported as `secret_not_read`); subscriptions and Entra directories that the configured reader cannot see. |

Whatever the source, the collector never sends a private key or a credential,
and it never changes anything on a target (see the README, "What the
collector sends, and what it never sends").

**Release 1 of Meiscope's service** is built and tested with the network
checks, Certificate Transparency and the AD CS export. The sources marked
"off by default" are supported from Release 2.

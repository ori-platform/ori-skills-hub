# Deploying ori-skills-hub

For whoever runs the Skills Hub in an environment. It covers the runtime, starting the server, the settings, the database, storage, the signing keys, TLS, the health check, upgrading and diagnostics.

The repository ships no image, compose file, service unit or infrastructure. How a host is provisioned, how secrets reach it, and what sits in front of it are the deployment's, and nothing here assumes them.

## The runtime

| Requirement | Why |
| --- | --- |
| CPython 3.15 (`requires-python = ">=3.15,<3.16"`) | `ssl.SSLContext.set_groups` first appears in 3.15. Earlier versions cannot set the TLS group list, so they cannot hold the transport policy. |
| OpenSSL 3.5 or later, as the library Python links | OpenSSL 3.5 is the first release with ML-KEM in its default provider, needed for `X25519MLKEM768`. |
| A Debian trixie base (the official `python:3.15` and `python:3.15-slim` images) or Alpine 3.25 (`python:3.15-alpine3.25`) | Both ship OpenSSL 3.5. |
| Never a bookworm base (`python:3.15-bookworm`, `python:3.15-slim-bookworm`) | Bookworm ships OpenSSL 3.0, which has no ML-KEM. |

The Hub checks this when it starts and refuses to run, naming the reason, when `set_groups` is missing, TLS 1.3 is missing, or `ssl.OPENSSL_VERSION_INFO` is below 3.5. To see what an interpreter links:

```bash
python3.15 -c 'import ssl; print(ssl.OPENSSL_VERSION, hasattr(ssl.SSLContext, "set_groups"))'
```

Install the dependencies from the hash-locked file, then the Hub without its dependencies, as CI does:

```bash
python -m pip install --require-hashes -r requirements.txt
python -m pip install --no-deps .
```

`requirements.txt` is resolved for CPython 3.15 on Linux; the command is in its header.

## Starting the server

| Command | What it does |
| --- | --- |
| `alembic upgrade head` | Applies the database migrations. Run it before the new server takes traffic. |
| `python -m hub.web.serve --host <address> --port <port>` | The server, over TLS, under the transport policy. Defaults: `127.0.0.1`, port `8443`. |

`hub.web.serve` builds the TLS context, then runs uvicorn on `hub.web.main:create_configured_app` in one process. It reads uvicorn's own `--ssl-*` options nowhere, and takes no worker count.

`uvicorn hub.web.main:create_configured_app --factory` serves the same application over plain HTTP. It is for local development only: it terminates no TLS, so it serves neither `hub.download` nor `hub.upload`. Never add uvicorn's `--ssl-certfile` and `--ssl-keyfile` to it either: uvicorn then builds its own context with the library's default groups, outside the policy.

The server needs `HUB_ADMIN_API_KEY` and the TLS files to start. With `HUB_PUBLISH_ENABLED=true` it also needs the scanner key and the signing keys (below).

## Settings

All settings are environment variables. `hub/core/config.py` and `hub/security/hub_keys.py` read them, and the Hub refuses to start with a bad value, naming the setting. `.env.example` lists them.

| Setting | Default | Meaning |
| --- | --- | --- |
| `HUB_ADMIN_API_KEY` | none, required | The admin bearer credential: printable ASCII, 32 to 4096 characters, no spaces. |
| `HUB_ADMIN_ACTOR_ID` | `bootstrap-admin` | The admin actor recorded in audit history; up to 255 characters, no control characters. |
| `HUB_AUTHOR_REGISTRATION_ENABLED` | `false` | Mounts author registration. `true` or `false`. |
| `HUB_AUTHOR_TOKEN_TTL_SECONDS` | `2592000` | Author credential lifetime, 300 to 7776000. |
| `HUB_PUBLISH_ENABLED` | `false` | Mounts the publish, public skill and admin review routes. Requires `HUB_VIRUSTOTAL_API_KEY`, the signing keys and `HUB_SCAN_WORKER_ENABLED=true`. |
| `HUB_VIRUSTOTAL_API_KEY` | unset | The scanner key. See README, [Malware Scanning](../README.md#malware-scanning), for the terms it needs. |
| `HUB_SCAN_WORKER_ENABLED` | `true` | Runs the scan worker in the server process. |
| `HUB_SCAN_LEASE_SECONDS` | `30` | Worker lease, 1 to 300. |
| `HUB_SCAN_MAX_ATTEMPTS` | `20` | Attempt budget, 1 to 1000. |
| `HUB_SCAN_MAX_AGE_SECONDS` | `86400` | Job lifetime, 60 to 604800. |
| `HUB_SCAN_INITIAL_BACKOFF_SECONDS`, `HUB_SCAN_MAX_BACKOFF_SECONDS`, `HUB_SCAN_JITTER_SECONDS` | `2`, `300`, `1` | Retry backoff. The maximum is at most 3600; the initial value and the jitter lie within it. |
| `HUB_DATABASE_URL` | `sqlite:///./.hub-data/skills-hub.db` | The database (below). |
| `HUB_STORAGE_BACKEND` | `local` | Only `local` is accepted. |
| `HUB_STORAGE_LOCAL_DIR` | `./.hub-data/tarballs` | The object store (below). |
| `HUB_TLS_CERT_FILE`, `HUB_TLS_KEY_FILE` | none, required by `hub.web.serve` | The server's PEM certificate chain and private key (below). |
| Signing keys: `HUB_ROOT_SIGNING_PRIVATE_KEY_FILE`, or `HUB_MANIFEST_SIGNING_PRIVATE_KEY_FILE` with `HUB_ARTIFACT_SIGNING_PRIVATE_KEY_FILE`, or their `*_B64` forms | unset | Required when publishing (below). |

`HUB_ENV` is read and changes nothing. No setting selects a TLS group, mode or protocol version.

## The database

SQLite only, through SQLAlchemy's `aiosqlite` driver. A `sqlite:///...` URL is normalised to `sqlite+aiosqlite:///...`; any other backend is refused at start. PostgreSQL is deferred (README, [Database](../README.md#database)).

Apply migrations with Alembic, from the repository root, under the same `HUB_DATABASE_URL` the server uses: `migrations/env.py` reads it, and falls back to `alembic.ini`'s `sqlalchemy.url` when it is unset.

```bash
HUB_DATABASE_URL=sqlite:////var/lib/ori-hub/skills-hub.db alembic upgrade head
```

`Database.bootstrap_schema()` is for local and test bootstrap only; deployed environments use Alembic. The migration that adds author identity refuses to run if it finds authors from the earlier unauthenticated bootstrap, and its downgrade refuses once an authenticated identity exists (README, [Author Identity Bootstrap](../README.md#author-identity-bootstrap)). SQLite triggers refuse changes to artifacts and audit rows.

Back up the database file together with the object store: each names objects the other holds.

## Storage

`HUB_STORAGE_LOCAL_DIR` holds a content-addressed store at `<dir>/objects/sha256/<digest>`, created on start. It holds the signed tarballs that downloads serve and the verified author uploads kept as scanner evidence; the second are never served. Objects are immutable and written atomically. No retention cleanup runs: include the store in the deployment's retention and deletion policy. Place it on persistent storage outside the release.

## The signing keys

Publishing needs the Hub's manifest and artifact signing keys. Generate them with `ori-hub-keys generate` into a directory outside every Git worktree, and configure them as files or inline values, as README, [Hub Signing Keys](../README.md#hub-signing-keys), describes. Read-only operation (`HUB_PUBLISH_ENABLED=false`) needs none. Keep them stable across restarts and releases: consumers verify downloads against their public trust anchors, which `/health` reports.

## TLS

TLS ends in the Hub process. The link classes come from [skills-hub-api/v1](https://github.com/ori-platform/ori-specs/blob/main/skills-hub-api/v1.md) *Transport security*, under [transport-security/v1](https://github.com/ori-platform/ori-specs/blob/main/transport-security/v1.md):

| Link class | Client | Server |
| --- | --- | --- |
| `hub.download` | An installer, the CLI or the SDK | The Hub (`python -m hub.web.serve`) |
| `hub.upload` | A publisher's tooling | The Hub (`python -m hub.web.serve`) |
| `hub.scan` | The Hub's scan client | VirusTotal; only the Hub's offer is covered |

Every class is at generation 1, in `offer` mode:

| Policy | Value |
| --- | --- |
| Groups, in order | `X25519MLKEM768`, `x25519`, `secp256r1` |
| Protocol versions | TLS 1.2 and TLS 1.3; the hybrid only over TLS 1.3 |
| Source | The release (`hub/security/transport.py`); no setting, no environment variable and no OpenSSL configuration file (`OPENSSL_CONF`) changes it |
| Policy updates | None in this version; a class changes only by release |

What a peer sees:

- A client offering `X25519MLKEM768` negotiates it, even when its first key share is classical: the server asks for the hybrid.
- A client offering only `x25519` or `secp256r1` is accepted over TLS 1.3, as `offer` mode requires, and so is one over TLS 1.2 that offers a group the certificate also allows. With an ECDSA P-256 certificate, TLS 1.2 also needs `secp256r1` among the client's groups, so an `x25519`-only TLS 1.2 client is refused; with an RSA certificate it is accepted.
- Between classical groups over TLS 1.3, the client's key share decides which one is used.
- A client offering only groups outside the list (such as `secp384r1`, `secp521r1`, `x448` or `ffdhe2048`), only finite-field DHE, or TLS 1.1 or older, fails the handshake.
- The scan client offers exactly the three groups, with a key share for `X25519MLKEM768`. It verifies the scanner's certificate against the certifi bundle, or the file or directory named by `SSL_CERT_FILE` or `SSL_CERT_DIR`. A scanner that accepts no group in the list fails the handshake, and the scan job retries later with the same offer. It connects to VirusTotal directly: it reads no proxy setting (`HTTPS_PROXY`, `ALL_PROXY`) and no `.netrc`, since a connection to an `https://` proxy would be TLS outside the policy.

**The certificate.** `HUB_TLS_CERT_FILE` is a PEM file holding the server certificate followed by any intermediates; `HUB_TLS_KEY_FILE` is its private key, unencrypted PEM. The Hub refuses to start when either is unset or unreadable, when they do not match, or when the key is encrypted. Certificate and chain algorithms are outside transport-security/v1. With an ECDSA P-256 certificate, a TLS 1.2 client must offer `secp256r1` among its groups. The repository does not say how certificates are issued or renewed; the server reads the files once, at start, so restart it after replacing them.

**Checking the negotiated group.** With an `openssl` 3.5 or later:

```bash
openssl s_client -connect hub.example:8443 -servername hub.example \
  -groups X25519MLKEM768 -tls1_3 </dev/null 2>&1 | grep 'Negotiated'
```

It prints `Negotiated TLS1.3 group: X25519MLKEM768`. Read that line, not `Protocol`: with `-groups secp521r1` the Hub closes the connection without an alert, and `s_client` reports an unexpected end of file yet still prints a `Protocol` line, with `Negotiated TLS1.3 group: <NULL>` (`NID: 0` in some `openssl` releases).

Anything in front of the Hub that ends TLS (a load balancer or proxy) becomes the endpoint of `hub.download` and `hub.upload`. The repository configures none, and none holds this policy. A deployment that adds one keeps the policy only by passing the TLS connection through to the Hub unterminated.

## Health check

`GET /health` answers 200 with the Hub release version, its skill-package and signing contract compatibility and, when signing keys are configured, the public trust anchors. It does not query the database. Use it for liveness checks over TLS:

```bash
curl --fail https://hub.example:8443/health
```

## Upgrading and rollback

| Step | Command |
| --- | --- |
| 1. Back up the database file and the object store. | The deployment's own |
| 2. Install the new release's locked dependencies and the release. | `pip install --require-hashes -r requirements.txt`, then `pip install --no-deps .` |
| 3. Apply its migrations. | `alembic upgrade head` |
| 4. Restart the server. | `python -m hub.web.serve ...` |

Do not start the new release if a migration fails. A release that moves the Python floor (this one moves it to 3.15) needs the interpreter replaced first; the old interpreter refuses the release's `requires-python`.

The repository defines no rollback procedure. Downgrade migrations exist, but some refuse once data depends on them (above), so the dependable rollback is to restore the backup from step 1 and reinstall the previous release with its own `requirements.txt`. A previous release on Python older than 3.15 holds no transport policy.

## Diagnostics

| Symptom | Cause |
| --- | --- |
| Start fails: `this Python cannot set TLS groups; the Hub needs CPython 3.15` | The interpreter is older than 3.15. |
| Start fails: `the Hub needs OpenSSL 3.5 or later; this Python links ...` | The interpreter links an older OpenSSL, as on bookworm. |
| Start fails: `this TLS library refused the transport group list` | The linked OpenSSL lacks a group, for example ML-KEM removed by a provider configuration. |
| Start fails: `HUB_TLS_CERT_FILE and HUB_TLS_KEY_FILE must both be set` | A TLS file setting is missing. |
| Start fails: `the TLS certificate or private key could not be loaded` | A file is unreadable, not PEM, or the key does not match the certificate. |
| Start fails: `the TLS private key is encrypted ...` | Decrypt the key into the file the setting names. |
| Start fails, naming another `HUB_*` setting | The value is missing or out of range (see Settings). |
| A client's handshake fails | It offers no group in the list, or only TLS 1.1 or older, or, over TLS 1.2 with an ECDSA P-256 certificate, not `secp256r1`. Check with `openssl s_client` above. |
| Scans stay pending | Read the job's last error, its `detail` in the author's scan status (`GET /api/skills/scans/{job_id}`), and the attempts and exhausted jobs in `/api/admin/skills/scan-metrics` (README, [Malware Scanning](../README.md#malware-scanning)). A refused TLS handshake with VirusTotal is a temporary scanner error, `VirusTotal request failed`, retried with backoff until the attempt budget runs out. |

The server's log goes to standard error, and uvicorn's access log to standard output.

# ori-skills-hub

Community skill registry for the Ori platform.

The Skills Hub is the server-side distribution layer for community skills. It is
not the trust boundary by itself: the Hub verifies signatures at publish time,
and [`ori-runtime`](https://github.com/ori-platform/ori-runtime) verifies
signatures again before loading community skills.

## Scope

Bootstrap scope:

- FastAPI-oriented service boundary.
- Skill metadata and review status models.
- Profile-separated Ed25519 signing, verification, and Hub key management.
- Tier C review gate helpers.
- Async SQLAlchemy persistence with append-only transition audit.
- Local filesystem storage backend for signed tarballs.
- Optional VirusTotal scan wrapper with safe disabled behavior.
- CI, pre-commit, license headers, and contribution guardrails.

Deferred production scope:

- Full authenticated publish pipeline and atomic Hub re-signing workflow.
- PostgreSQL backend.
- S3-compatible tarball storage.
- GitHub OAuth author registration.
- Full publish/download API persistence.
- Runtime SkillLoader integration matrix against released runtime versions.

## Contract Baselines

| Component | Baseline |
|---|---|
| Runtime | [`ori-runtime`](https://github.com/ori-platform/ori-runtime) `v0.9.0-beta.2+` |
| Specs | [`ori-specs`](https://github.com/ori-platform/ori-specs) `v1` |

Relevant contracts:

- [`skills-package/v2`](https://github.com/ori-platform/ori-specs/blob/main/skills-package/v2.md)
- [`signing/v1`](https://github.com/ori-platform/ori-specs/blob/main/signing/v1.md)

`GET /health` reports the Hub release version and its supported skill-package
and signing contract compatibility. Signing compatibility includes the artifact
metadata schema and pinned signing-vector SHA-256; it never reports a runtime
release number, secrets, or raw deployment configuration.

## Transport Security

The Hub's TLS links follow
[`skills-hub-api/v1`](https://github.com/ori-platform/ori-specs/blob/main/skills-hub-api/v1.md)
*Transport security*, which adopts
[`transport-security/v1`](https://github.com/ori-platform/ori-specs/blob/main/transport-security/v1.md).
`hub.download` and `hub.upload` have the Hub as server; `hub.scan` has the Hub
as client of the malware scanner, where only the Hub's offer is covered. Each
is at generation 1 in `offer` mode: the groups `X25519MLKEM768`, `x25519` and
`secp256r1`, in that order, over TLS 1.2 or later. `hub.security.transport`
builds every TLS context the Hub uses, and no setting selects a group, a mode
or a protocol version. The Hub refuses to start on a Python without
`SSLContext.set_groups` or with OpenSSL older than 3.5.

TLS ends in the Hub process, started by `python -m hub.web.serve`. Operating
it, including the certificate, is in [docs/deployment.md](docs/deployment.md).

## Package Layout

```text
hub/
  core/          config, models, review gate, validation contracts
  db/            async lifecycle, internal mappings, transactional repository
  security/      profile-separated Ed25519 signing and key management
  storage/       local storage backend now; S3 later
  integrations/  optional external scanners/services
  web/           FastAPI app assembly
```

## Dependency Policy

Human-edited dependency intent lives in `requirements.in` and
`requirements-dev.in`, and `pyproject.toml` must mirror those ranges exactly.
Pinned install artifacts live in `requirements.txt` and `requirements-dev.txt`.
This mirrors [`ori-runtime`](https://github.com/ori-platform/ori-runtime) and
keeps bootstrap installs reproducible while still making dependency updates
reviewable.

When changing dependencies, edit the `.in` file first, mirror that intent in
`pyproject.toml`, regenerate the matching `.txt` file with the `uv pip compile`
command in its header, and review the diff before committing. That command
resolves for CPython 3.15 on Linux. `scripts/check_dependency_alignment.py` keeps
these files from drifting.

## Development

The Hub needs CPython 3.15 linked against OpenSSL 3.5 or later; see
[Transport Security](#transport-security).

```bash
python3.15 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python -m pip install --no-deps -e .
pre-commit install
pre-commit run --all-files
pytest -q
```

## Database

The current bootstrap uses SQLite through SQLAlchemy's async `aiosqlite` driver.
The existing `sqlite:///...` `HUB_DATABASE_URL` shorthand is normalized
internally. Other backends fail configuration explicitly until the deferred
PostgreSQL posture, driver, and equivalent database-level guards are delivered.

Apply schema changes with Alembic:

```bash
alembic upgrade head
```

`Database.bootstrap_schema()` exists for local and isolated test bootstrap and
is safe to call repeatedly. Deployed environments should use Alembic instead.
Writes go through `HubRepository`, which commits publication records and their
audit events atomically, performs conditional review transitions, and uses an
atomic database update for download counts. SQLite triggers also reject
physical mutation of artifacts or transition audit rows, forged audit
timestamps, illegal initial states, and illegal status transitions.

## Author Identity Bootstrap

Author registration is disabled by default. A deployment must opt in and
provide an explicit bootstrap authority:

```bash
HUB_ADMIN_API_KEY=<at-least-32-random-characters>
HUB_ADMIN_ACTOR_ID=bootstrap-admin
HUB_AUTHOR_REGISTRATION_ENABLED=true
HUB_AUTHOR_TOKEN_TTL_SECONDS=2592000
```

After applying migrations, start the environment-backed application factory
over TLS:

```bash
alembic upgrade head
HUB_TLS_CERT_FILE=/run/secrets/hub-tls-cert.pem \
HUB_TLS_KEY_FILE=/run/secrets/hub-tls-key.pem \
python -m hub.web.serve --host 0.0.0.0 --port 8443
```

For local development only, `uvicorn hub.web.main:create_configured_app
--factory` serves the same application over plain HTTP. It serves no TLS
link of skills-hub-api/v1; see [Transport Security](#transport-security).

The registration, key-rotation, credential-rotation, and revocation endpoints
require the admin bearer credential plus `Idempotency-Key` and
`X-Correlation-ID` headers. Author bearer credentials cannot call these admin
endpoints. They identify a stable author actor for the publication API.

Author bearer credentials are generated from the operating system CSPRNG, not
derived from the admin key or another predictable value. The raw credential is
returned only during registration or credential rotation, with responses
marked `no-store`; the database retains only an opaque lookup value and a
SHA-256 digest. Key rotation, credential rotation, and revocation preserve
append-only identity history and invalidate superseded credentials
immediately.

Signing-key and bearer-credential rotation also require a positive
`expected_identity_revision` in the JSON body. Callers must use the revision
returned by registration or the most recent identity mutation. A stale revision
returns `409` before any key, credential, or audit record is created, so
overlapping rotations based on the same identity snapshot have exactly one
winner. Author revocation intentionally has no revision precondition: it is an
unconditional safety action that must remain available after intervening
identity changes.

An author bearer credential is reusable until it expires or is revoked. It is
not a per-request nonce, so deployments must expose these endpoints over HTTPS.
Identity mutation idempotency keys are single-use per authenticated admin
actor. Replaying one returns a conflict and never re-discloses a raw
credential.
Publication request idempotency and upload replay protection belong to the
publication pipeline rather than the identity bootstrap API.

The HUB-006 migration fails closed if it finds authors created through the
earlier unauthenticated database bootstrap. Those records cannot be promoted
into authenticated identities without inventing credential and audit history.
An operator must migrate or remove them explicitly before retrying the schema
upgrade. Downgrade also fails closed after an authenticated identity has been
registered, preventing silent deletion of key and audit history.

Author keys are recognised by their Ed25519 key identity, the key's 32 bytes
with bit 255 cleared, as ed25519-key-admission/v1 requires, so a key and its
negation are one key. Registration and key rotation refuse with 409 any key
whose identity matches a stored key, including revoked keys and other
authors' keys. The migration that fingerprints stored keys by identity fails
closed if two stored author keys share one identity, and names their author
key ids. Those keys share one key identity, so an operator must decide which
to keep and migrate or remove the others explicitly before retrying the
upgrade.

## Publish API

Authenticated authors publish a signed skill archive with `POST /api/skills`.
The request body is the raw gzip-compressed tarball. It requires these headers:

- `Authorization: Bearer <author credential>`
- `X-Author-Artifact-Metadata`: strict JSON detached metadata for the author's
  signature over the exact upload bytes
- `Idempotency-Key`: a single-use publication request key
- `X-Correlation-ID`: an operator-visible request correlation identifier

The Hub verifies the author signature before archive inspection or durable
storage. A successful request returns `201 Created` with `name`, `version`,
`status`, `artifact_digest`, and `manifest_digest`; it never returns signature
material. Replayed idempotency keys and existing skill versions return `409`.
Malformed, invalid, or tampered archives and metadata return `422`; archives
over the ingress limit return `413`.

Tier C skills always enter `pending_review`. A suspicious or unavailable
scanner result also remains `pending_review`, even for lower-tier skills. Hub
admission is distribution evidence, not runtime authority: `ori-runtime`
independently verifies the signed package before execution.

## Admin Review API

Review endpoints require the configured admin bearer credential plus a
single-use `Idempotency-Key` and an operator-visible `X-Correlation-ID`.
Every transition also requires a non-empty JSON `reason`; the authenticated
admin actor, prior and new state, reason, correlation ID, and idempotency key
are recorded in append-only audit history.

- `GET /api/admin/skills` lists pending-review records; use `limit` (1-100) to
  bound the result set.
- `POST /api/admin/skills/{name}/{version}/approve` transitions a
  `pending_review` skill to `listed`.
- `POST /api/admin/skills/{name}/{version}/reject` transitions a
  `pending_review` skill to `rejected`.
- `POST /api/admin/skills/{name}/{version}/unlist` transitions a `listed`
  skill to `unlisted` without deleting its artifact or audit history.

Invalid, stale, concurrent, or replayed transitions return `409`; missing
skills return `404`. Author bearer credentials are never accepted by these
endpoints.

## Public Skill API

The public reads follow `ori-specs/skills-hub-api/v1`. They expose only listed
skill versions; pending-review, rejected and unlisted records are never
included in a list or detail page.

- `GET /api/skills` lists listed skill names in ascending byte order, `limit`
  (1-100, default 50) at a time, with an opaque `next_cursor` that is `null` on
  the last page.
- `GET /api/skills/{name}` lists one name's listed versions, oldest listing
  first, paged the same way.
- `GET /api/skills/{name}/download?version={version}` returns the exact signed
  artifact for one listed version. `version` is required; the Hub never
  selects an implicit latest version.
- `GET /api/skills/{name}/digest?version={version}` returns the signing/v3
  `skill_digest` statement for one listed version, signed under the Hub
  artifact key. An unknown version answers `404 version_unknown`, a withdrawn
  one `410 version_unlisted`.

Names and versions outside v1's forms are never shown, so a page may hold fewer
than `limit` entries. Bodies are canonical JSON carrying `"v":1`, and a
refusal is `{"error":...,"v":1}`. Causes in the same group get identical answers,
so a refusal does not tell a missing name from a withdrawn one.

Downloads use `application/octet-stream` with a safe attachment filename and
`X-Content-Type-Options: nosniff`. The Hub returns `X-Hub-Artifact-Metadata`:
canonical padded base64 of a bounded strict JSON document containing the v1
schema, artifact digest, and Hub detached signature for the exact response
bytes. Consumers must verify this metadata against the Hub artifact trust
anchor before extracting the archive. The Hub verifies the stored
content-addressed object before incrementing its download counter; unavailable
or corrupted artifacts return `503` without incrementing the counter.

Each client may make `HUB_PUBLIC_READS_PER_MINUTE` public reads (default 300)
in a fixed 60-second window; past that it is answered `429 rate_limited` with
`Retry-After`. A client is its peer address: an IPv4 address, or the /64 that
holds an IPv6 address, with an IPv4-mapped address counted as its IPv4
address. The Hub tracks at most `HUB_PUBLIC_READ_MAX_CLIENTS` clients (default
10,000); while every tracked window is still open, a new client is answered
`503 unavailable` with `Retry-After`. At most `HUB_PUBLIC_READ_MAX_CONCURRENT`
public reads (default 64) are answered at once; a read past that is answered
`503 unavailable` with `Retry-After: 1`. These counts are kept in each Hub
process on its own. A party holding more addresses or IPv6 /64s than
`HUB_PUBLIC_READ_MAX_CLIENTS` can hold every tracked window open, so that new
clients are answered `503` meanwhile.

These bounds cover the public reads only, not publishing or the author and
admin routes.

`python -m hub.web.serve` takes each client from its socket's peer address,
never from a forwarded header. It answers `400` to a request whose header block
is still incomplete past 16 KiB. A block that arrives whole in one read of the
event loop, at most 256 KiB, is parsed whatever its size, so a header block
holds at most 256 KiB. With up to 64 concurrent reads of a 16 MiB artifact
each, the bodies of downloads in flight hold up to about 1 GiB per process.

## Hub Signing Keys

The Hub uses distinct APIs for the two signing profiles in
`ori-specs/signing/v1`:

- the manifest profile signs the canonical parsed `skill.yaml` mapping for
  runtime verification;
- the artifact profile signs the exact final downloadable bytes and emits
  strict detached metadata for SDK/CLI verification.

Generate isolated profile keys into a new directory outside every Git
worktree:

```bash
ori-hub-keys generate --output-dir /secure/bootstrap/ori-hub-keys
```

The command creates private files with mode `0600`, refuses to overwrite an
existing directory, and prints only file locations and public trust anchors.
It does not print private key material. Separate profile keys are the default;
`--shared-root-key` must be supplied explicitly to use one keypair for both
profiles.

Production secret configuration must use exactly one of these forms:

```text
HUB_ROOT_SIGNING_PRIVATE_KEY_FILE=/run/secrets/hub-root-private-key.b64
```

or:

```text
HUB_MANIFEST_SIGNING_PRIVATE_KEY_FILE=/run/secrets/hub-manifest-private-key.b64
HUB_ARTIFACT_SIGNING_PRIVATE_KEY_FILE=/run/secrets/hub-artifact-private-key.b64
```

The corresponding `*_B64` variables are supported for secret managers that
inject environment values directly. File and inline sources cannot be mixed
for the same key, and shared-root material cannot be combined with
profile-specific material. Publish-capable startup fails closed when sources
are missing, partial, malformed, or ambiguous. Read-only mode may omit them.

Set `HUB_PUBLISH_ENABLED=true` to mount the publish, public skill, and admin
review routes. This mode also requires `HUB_VIRUSTOTAL_API_KEY`; startup fails
closed if either the scanner key or a complete signing-key configuration is
absent. Leave it unset or `false` for explicit read-only operation.

Only `manifest_public_key_b64` and `artifact_public_key_b64` are exposed by the
safe trust-anchor and health surfaces. The shared signing vector corpus is
pinned at SHA-256
`13832babac98468ddd368aafd04c5140bba771f568500c50d4bac60c8588fddc`.

## Skill Archive Safety

Skill package inspection and rebuild use `hub.storage.tarball` and never extract
untrusted members onto the Hub filesystem. Accepted packages are gzip-compressed
tar archives containing exactly one `skill.yaml` at archive root or one
directory deep. Wrapped packages must keep every member under that one package
directory. Only canonical, portable regular-file and directory paths are
accepted; links, sparse files, devices, traversal, duplicate paths, ambiguous
manifests, YAML aliases, and non-JSON manifest values fail closed.

Default limits are 10 MiB compressed, 64 MiB expanded tar data, 512 members,
16 MiB per file, 48 MiB total file payload, and 512 KiB for `skill.yaml`. The
manifest is parsed to at most 32 levels of nesting, 20,000 nodes and 1,000
entries in one sequence or mapping, as skills-package/v2 bounds it. Publication
refuses a package carrying `hooks.py`, as a file or a directory and in any
letter case, beside its `skill.yaml`: runtimes refuse community hooks, and the
skill would run without them.
Rebuilds preserve safe member paths and non-manifest payloads, normalize
untrusted archive metadata, and require every manifest field except the
top-level `signature` to remain semantically unchanged.

## Skill Contract Validation

Decoded manifests are validated by `hub.core.validation` without importing
runtime or SDK internals. The validator enforces manifest field shapes, trigger
and action tiers, names, references, duplicate defenses,
history-placeholder limit, and Tier B/C execution invariants. No package may
declare Tier D, on a trigger or an action, and `bypass_llm` must be false.
Physical Tier B actions require approval or post-action policy, never both;
`requires_approval` is a trigger field, refused on an action entry. Tier C safe
defaults must use the built-in dashboard log or resolve to declared Tier A
actions.

Identity fields are bounded: `name` to 64 characters in the form
`[A-Za-z0-9][A-Za-z0-9._-]*`, `author` to 128 and `version` to 32, and none may
carry a control or format character (including U+202E), a line or paragraph
separator, or a surrogate. Workload budgets cap a skill at 64 triggers, 32
sensors, 256 trigger-and-sensor subscriptions, 64 declared actions, 16 default
actions per trigger and 256 in all, 64 prompts and 256 config entries. `config`
may not use `value`, `sensor_id`, `sensor_type`, `unit` or `quality`, the names
of the sensor reading.

Review classification consumes the same validated result. Malformed metadata is
rejected instead of being classified for automatic listing, and any valid
trigger or declared action carrying Tier C authority requires manual review.
Descriptive top-level extensions remain intact and validation never opens or
executes package hook code.

## Malware Scanning

VirusTotal scanning is optional for local development. Setting
`HUB_VIRUSTOTAL_API_KEY` enables submission of the author-supplied skill archive
to the fixed VirusTotal v3 [file upload endpoint](https://docs.virustotal.com/reference/files-scan),
followed by bounded polling of the returned
[analysis](https://docs.virustotal.com/reference/analysis). VirusTotal's
standard file API may share submitted samples with its security community, so
deployments must account for that external data handling before enabling the
integration. Production operators must also use an API entitlement that permits
their commercial workflow and comply with the applicable
[VirusTotal API terms](https://docs.virustotal.com/reference/getting-started);
a community/public API key is not sufficient authorization for commercial Hub
operation.

Production publication uses durable asynchronous orchestration. After author
authentication, exact-byte signature verification, bounded validation, Hub
signing, and immutable storage, the Hub atomically creates a non-public
publication and a `pending_submission` scan job. The HTTP request returns
`202 Accepted`; a background worker later submits the verified author archive
and polls one analysis response per leased attempt. Publish requests never wait
for VirusTotal queueing or polling.

Jobs use atomic, expiring worker leases, bounded exponential backoff with
jitter, bounded `Retry-After`, an attempt budget, and a maximum lifetime. Every
state and evidence change is recorded. Expired leases are recoverable after a
worker or service restart. Shutdown cancels the local worker without deleting
jobs or leases; any active lease expires and another worker can recover it.
Provider submission is at-least-once when termination happens after VirusTotal
accepts a sample but before its opaque analysis ID commits. Duplicate provider
submission cannot duplicate the Hub publication, scan job, evidence-driven
visibility transition, or audit record.

The exact verified author upload is retained in content-addressed local storage
as durable scanner input and evidence, including when the eventual verdict is
malicious. It is never served by public download routes. Operators must include
this non-public evidence store in their retention and deletion policy; automated
retention cleanup is not yet implemented.

A result is
`clean` only when VirusTotal reports a completed analysis, zero malicious and
suspicious detections, and a strict majority of affirmative `harmless` results
over all `undetected`, failed, timed-out, confirmed-timeout, and unsupported
engine outcomes. An all-`undetected` result, a tie, or an inconclusive majority
requires manual review. Malicious detections return `malicious`; suspicious,
inconclusive, malformed, timed-out, rate-limited, authentication-failed, and
other unavailable outcomes remain non-public for retry or manual review.

Clean Tier A/B publications are listed only after the normalized evidence is
durable and the existing append-only audit transition commits in the same
transaction. Clean Tier C publications remain pending manual review.
Malicious publications are rejected through the same audited transition path.
Exhausted, suspicious, malformed, rate-limited, authentication-failed, and
unavailable jobs never list automatically.

Without an API key the scanner records `skipped`. Under the Hub listing policy,
both `skipped` and `pending_manual_review` keep an upload pending for a human
decision; scanner unavailability never produces an automatic listing. API keys
are sent only in the VirusTotal `x-apikey` request header and are not included in
scanner results or logs.

Authenticated authors can query the bounded, non-secret scan status URL returned
by publication. Administrators can inspect `/api/admin/skills/scan-metrics` for
queue depth, oldest age, attempts, verdict counts, rate limits, exhausted jobs,
and worker latency. Provider analysis identifiers, raw provider responses,
author credentials, API keys, and private signing material are not exposed.

## Security Gate

Any skill declaring Tier C action authority must enter
`pending_review` and must not be publicly listed until admin approval.

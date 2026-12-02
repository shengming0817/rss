# rss-device-command-postgres

Atomic PostgreSQL companion for `rss-device-command` 0.1.0. It shares the existing
`rss-transactional-messaging-postgres::PgTransaction` with command, authority, Inbox and Outbox
writes. It owns neither a second pool nor commit/rollback. PostgreSQL 16+ and the same SQLx 0.9
version as the messaging adapter are required.

## Installation and ownership

An external migrator executes `MIGRATION_SQL` as a dedicated NOSUPERUSER NOBYPASSRLS schema owner.
The fresh `rss_device_command` schema contains only authorities and commands with dispatch
identity. Every tenant table has ENABLE/FORCE RLS. Grant the runtime role schema USAGE, table
SELECT and function EXECUTE; no direct DML, schema CREATE, owner membership or bypass privileges.
Function search paths and PUBLIC revocations are part of the fresh installation. The host may grant
access to a shared service login or provision several logins independently. Function definitions
are derived from the bundled migration: admission verifies their bodies, parameter names/types,
return types, function language and execution attributes, including CALLED ON NULL INPUT. Tables must
be ordinary permanent relations with no non-internal triggers or rewrite rules. These checks
run on the supplied transaction connection and never invoke a business function or repair DDL.
Restore the version-matched definitions before retrying; no compatibility bypass is provided.
Trusted administrator DDL after construction remains outside the admission guarantee. The owner must
not be reachable through SET ROLE. Products provision roles and execute migrations.

Calling `save_page` requires EXECUTE. A missed version raises a serialization failure and rolls back the entire transaction.
Retry the page from the last committed cursor after checking the transaction outcome.

Install the separately versioned messaging schema with its own documented runtime grants. New
component installations never read, modify, migrate or adopt historical `device_commands` rows.
Install the bundled schema on an empty database.

`PgStore::new(tx, writer, CommandClock::Postgres, BatchLimit::default())` checks the component
revision, relations, RLS policies and functions on the supplied tenant-bound transaction.
Every constructor and operation validates the transaction's private runtime provenance against
its Outbox owner. Distinct PgRuntime instances are rejected even for the same database; share
the original Arc or construct a new paired store after reconnecting. `PgRuntime` remains the connection/TLS/deadline/quarantine owner. Companion SQL is
trusted infrastructure, not a sandbox for arbitrary application SQL: do not change the tenant
setting, issue transaction control, or bypass the typed repository operations.

## Use and uncertainty

See the runnable composition in [`rss-examples`](../examples/README.md). The application supplies the configured runtime,
exact command identity, authenticated report, and immutable authored message. The store verifies
scope and persists the complete message domain/identity/fingerprint. Protocol encoding and the mapping
between payload and command intent remain product responsibilities.

- Initialize authority explicitly. Queue multiple commands using the same authority; commands
  are unique by `(tenant, command ID)`, not by device. A dispatch message can belong to only one
  command in its tenant. Same create facts replay; different facts conflict.
- Ordinary commands share their scope’s authority row. Transactions that will advance a scope call advance before other command operations on it, taking the exclusive lock first.
  Creation serializes each tenant-local command ID, and point mutations lock the command row
  before sampling time and applying version CAS. Batch writes acquire rows in command-ID order. Authority advancement and supersession use the same transaction. Pages
  bound memory, while the original transaction deadline bounds the entire authority change.
- Across a multi-command transaction, visit tenant-local command IDs in ascending byte order
  (PostgreSQL `COLLATE "C"`) for creation, locking point operations and page saves alike.
  An exact recovery page returns request order but writes in sorted ID order. Compose it with
  earlier or later writes only if the complete lock sequence is ordered. Run a scan with
  unknown/overlapping IDs in a separate transaction or use one complete exact recovery page.
  PostgreSQL can abort a transaction on a deadlock (40P01). Retry the whole callback only
  after confirmed rollback of a transient failure, with replayable inputs, renewed authorization
  and enough of the original deadline. Read back uncertain settlement first.
- For ordered dispatch, the composition owner calls `tx.prepare_outbox_partitions` with the complete
  transaction partition set before command/authority mutations; repositories do not add locks incrementally.
- Direct creation stores the frozen content digest. Claim by exact device, coordinate, command and
  caller-supplied issuance ID. Claim after all writes that can change eligibility. Eligible describes the row and server
  time at the claim operation. At response handoff check the committed candidate against
  the latest command and current time with `dispatch_id_at`, revalidate product authorization,
  and apply the protocol’s resend rule. Suppress the response on any failed check. After uncertain settlement load the command, recheck policy and retry the same
  identity. Received and terminal commands yield no grant. Provide the original ID on direct reports.
  Direct commands require no dispatch row or publication query. Both paths use the same transaction.
- Outbox append and command admission commit together. Broker publish itself is outside this
  transaction and remains at-least-once. Never mint a new message ID for an ambiguous attempt.
- `recover` and `recover_exact` share the same lifecycle implementation. The messaging adapter checks each selected dispatch's persisted domain, message ID and fingerprint using one publication query per page. A scope may contain commands
  from several messaging domains; recovery never substitutes the current relay domain. Pending,
  in-flight and dead-lettered delivery are not device rejection. Missing dispatch or changed
  identity is an error. `dispatched_at` is the database time this component observes durable
  confirmation, not the original broker confirmation timestamp.
- Run bounded recovery pages under `PgRuntime::local_tx`; commit before using their cursor.
  Only `Committed(page)` advances the cursor to `page.after`; all other outcomes retain the
  original cursor. The example accepts that explicit cursor instead of restarting every page.
- For caller-selected candidates, construct `ExactCommandIds` from the caller's ID slice,
  pass the page as the context of `PgRuntime::local_tx_with_context`, and call
  `store.recover_exact(tx, scope, *page)` inside its callback. The
  [device-command example](../examples/src/device_command/mod.rs) demonstrates this borrow.
  Every page locks authority once. A nonempty page performs one tenant-local lookup and
  returns one slot per request ID in order. Missing IDs yield empty slots. A command on
  another device rejects the whole page. Propagate the error from the transaction callback
  to roll back caller writes. Terminal snapshots retain their persisted milestones.
  Only changed rows enter the single version-checked page save.
  After commit ACK loss, reload exact commands/authority before deciding to retry. Preserve
  all `LocalTxAttempt` variants, including CommitUnknown and RollbackFailed. Dropped mutating
  futures quarantine their unresolved connection through the existing transaction owner.
- Device reports are strict. When `Transition.outcome` is OutOfOrder, a `PgConsumerEffect` returns
  a transient handler failure, so `PgConsumerTx` rolls back and no terminal Inbox receipt is
  written. Release the claim and redeliver persistently. The example decoder derives each report from the current envelope; a fixed unrelated report
  cannot be reused for other messages. Known conflict/fenced input becomes terminal rejection
  through the consumer savepoint, while storage corruption/configuration faults remain
  infrastructure failures. All successful state transitions and terminal Inbox receipts share
  that consumer transaction; no second ingress ledger exists.

Cancellation/expiry/supersession do not retract an already admitted outbox message. Old commands
may still be delivered or executed; product device/gateway enforcement must check generation and
epoch. Server-side rejection proves only that this library did not advance its current command.
Selecting an ordered device partition is a product choice: the messaging adapter's dead-letter
head blocks successors, including later commands. This component does not bypass that policy.

## Evidence and independent consumption

The public consumer runs on TLS PostgreSQL with the device runtime grants.

`python3 hack/device-command-package-proof.py --source` runs independent core-only and PostgreSQL source consumers. With
`--artifacts DIR --revision SHA` it consumes the exact candidate bundle and checks its identities.
Defaults are empty. Runtime hosting, production migrations and product T3 remain external.

Source: `5b63e10a1b396b0ff70b7d1e6e55db296cd7a891`, historical device_command.rs and migrations
0082/0087/0103; they are extraction sources, not proof that this implementation passed.

ref: launchbadge/sqlx sqlx-core/src/transaction.rs@v0.9.0


执行示例和输入/结果说明见 [rss-examples](../examples/README.md)。独立源码使用
`python3 hack/device-command-package-proof.py --source`；固定 artifact 使用
`python3 hack/device-command-package-proof.py --artifacts DIR --revision SHA`。
两种模式实际运行公共 API 场景，正式验收绑定同一 clean revision、版本和 archive digest。

ref: postgres src/backend/utils/adt/acl.c@REL_16_10

Command composition explicitly separates `bootstrap` from `enqueue`. Bootstrap initializes device
authority once; enqueue only queues or exactly replays the original spec/message. After authority
advances, an exact replay returns the original command at its current durable state, without adding
a command or outbox row. A new command with the old coordinate remains fenced.

The final `PgStore::new` argument selects authority-supersede page size using `BatchLimit` (1–1024).
`BatchLimit::default()` retains 64. All pages share the caller's transaction and deadline; recovery
cursors become usable only after the caller confirms commit.

### Reproducing authority takeover measurements

Use an isolated PostgreSQL fixture on the same host and choose the comparison revision, active
command counts and supersession page size explicitly. For PostgreSQL 17.6 and page size 64:

```sh
export CI_MEASUREMENT='{"baseline":"<40-hex-comparison-commit>","load":{"active":[0,1,64,65,256,1024]},"configuration":{"pg_version_num":170006,"page_size":64}}'
python3 tests/device-command-postgres-integration/compare_authority.py --ci \
  --output .local-ci-runs/authority-ci-01
```

This runs the explicit `make ci CI_PART=tests` measurement on the current checkout. The
exporter verifies the successful provider verdict against the exact build manifest, then
saves both and a `measurement.json` containing the candidate, archive digest, executed
binary and test name, Cargo arguments, resolved features, target platforms and samples.

To measure a revision that predates this harness, use the same `CI_MEASUREMENT` and run:

```sh
python3 tests/device-command-postgres-integration/compare_authority.py \
  --candidate HEAD --output .local-ci-runs/authority-comparison-01
```

Choose a new output directory. The comparison runs the candidate's test code with each
revision's production libraries. It fetches dependencies under each original lockfile,
checks external versions and checksums after overlaying the harness, and runs both revisions on the same host. It validates every
requested sample and retains separate baseline and candidate JSON and process logs.

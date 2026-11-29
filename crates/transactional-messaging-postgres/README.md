# PostgreSQL transactional messaging

`rss-transactional-messaging-postgres` 0.1 is an experimental, independently packaged adapter.
The core remains provider-neutral. Installation, role provisioning, business tables, deployment,
database operations and operator authorization belong to the consumer. Explicit library recovery is described below.

Trusted companion infrastructure borrows `PgTransaction` through `with_connection`, or
`with_connection_context` when the operation also reborrows non-static host context; application
handlers receive typed repositories. Both methods retain the transaction’s existing deadline. The borrow bounds reference lifetimes, not arbitrary SQL:
trusted code must not issue transaction-control SQL or change tenant settings.

Every operation consumes one injected monotonic deadline. Unacknowledged transaction settlement
quarantines the connection. PostgreSQL time, not the application clock, decides durable lease
ownership and same-ID delivery expiry. No legacy schema is read, migrated or adopted.

Consumer-capable runtimes share one pool across workers and reserve one connection for
Inbox and local-projection renewal. Constructing an Inbox requires at least two connections.
Direct callers use `reserve_claim`, await `acquire`, and pass the single-use permit to `claim`
on the same runtime. Dropping a pending wait withdraws it from the ordinary-capacity queue.
A transferred permit holds its slot until consumed or dropped, including after its original
I/O cutoff. Drop an unused permit promptly to make capacity available to another worker.
An acquired claim holds its same-pool slot through handoff to the effect. Direct callers must drive
or release their claims; dropping a claim returns its local capacity and leaves durable lease expiry authoritative.

## Installation and privileges

Use an external migrator to provision a `rss_tmsg_relay` role with
`NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION` and no membership
in any other role, then execute the complete `MIGRATION_SQL` (`migrations/install.sql`). The migrator must be able to transfer
function ownership to that role. Do not run migrations through the application pool.

Registry consumers obtain the same versioned SQL through
`rss_transactional_messaging_postgres::MIGRATION_SQL`; the `.crate` also contains the installation
file. Pin the adapter version in the external migrator (`rss-transactional-messaging-postgres =
"=0.1.0"`) so its SQL and runtime come from the same release. The constant does not execute DDL.

### Database delivery policy

The fresh installer seeds one policy row. To choose a different initial policy, execute
`SET LOCAL` in the same installation transaction before `MIGRATION_SQL`. The five
integer-second settings are `rss.install_window_seconds`, `rss.install_safety_seconds`,
`rss.install_receipt_seconds`, `rss.install_retry_initial_seconds` and
`rss.install_retry_max_seconds`. Defaults are 86400, 86400, 604800, 1 and 3600 respectively.
All durations are positive signed 32-bit seconds. Receipt retention must strictly exceed window
plus safety, and maximum retry must cover the initial retry.

After installation the external owner changes these five columns together using SQL UPDATE
on `rss_transactional_messaging.policy WHERE revision=1`. The database serializes the change
with first claims and archive decisions. On a reduction, the row preserves the furthest prior
HOT and receipt protection deadlines. This can defer HOT cleanup across the database until
outstanding protection expires. Reapplying the same values does not move either deadline.
The next first claim freezes its window using database time. Renewal, redrive and DR use the
stored absolute deadline. Each new retry is scheduled at or before that deadline; an existing retry keeps its scheduled time. An archive whose proof
falls short after a policy increase returns a retention error and keeps its HOT capsule.

The runtime login must not own the schema/tables, be superuser, have BYPASSRLS, or belong to the
relay role. Grant it schema USAGE; policy SELECT; Inbox SELECT/INSERT/UPDATE/DELETE; Outbox
SELECT; and EXECUTE on `check_execution`, the three relay functions, `next_outbox_wakeup(uuid,text)`, `prepare_outbox_partitions(jsonb)`
and `append_outbox(bytea,jsonb)`. Give it no Outbox INSERT, allocator access or sequence privilege. Grant no schema
CREATE or policy mutation rights. The migration revokes PUBLIC EXECUTE. RLS remains ENABLE/FORCE,
including for the non-bypass relay function owner through its explicit Outbox-only policy.

`PgOutboxStore::next_wakeup(binding, deadline)` reads eligibility independently of the claim scan cursor for the selected
tenant and configured domain. Hosts query other tenants separately when composing a waiting strategy. `OutboxWakeup::due_now()` reports already-due work;
`next_deadline()` separately reports the earliest future eligibility, including retry/lease and active
DR state. The deadline uses the injected runtime clock and is anchored before database I/O, so the
query cannot extend the wait. Due work may be locked or claimed concurrently: bound immediate rescans
and retain a recovery scan. These hints do not claim, settle, prove delivery or grant tenant access.
The fresh schema stores message metadata in `envelope` and the payload in `payload bytea`; the explicit retention capability below can retire eligible Published bodies.
The external migrator grants `next_outbox_wakeup(uuid,text)` to relay/consumer roles; private
`outbox_candidates(uuid,text,timestamptz,timestamptz,integer)` remains accessible only to the relay function owner.

A producer that only commits business state and appends/reads Outbox uses
`PgRuntime::connect_producer(config, timer, storage)`. Grant schema USAGE, policy/Outbox SELECT,
`check_execution()`, `prepare_outbox_partitions(jsonb)` and `append_outbox(bytea,jsonb)` EXECUTE, but no Inbox privileges and no
`claim_outbox`, `next_outbox_wakeup`, `outbox_lease` or `settle_outbox` EXECUTE. Admission rejects those extra
capabilities, including inherited grants; PostgreSQL also denies relay calls at execution.
Construct `PgOutboxWriter::new(runtime.clone(), domain)` from that shared runtime, and call
`OutboxWriter::append` inside its `local_tx` alongside business SQL. The writer needs no publisher,
receipt type or delivery budget and exposes no claim/lease/settle or underlying runtime accessor.
Its private runtime provenance rejects transactions from another runtime, even on the same database.
The handle limits the Rust API; actual SQL authority remains governed by PostgreSQL ACLs.

The full runtime constructor retains its existing consumer/relay requirements. Both profiles
verify the same schema/definer/RLS/fencing contract using the PostgreSQL catalogs; lack of
Inbox access does not hide schema drift behind information_schema visibility filtering.

The relay definer is a closed component identity: it must not receive any parent role membership,
including grants with INHERIT/SET disabled or an ADMIN option. A direct membership is the first edge
of every indirect permission path, so rejecting those edges closes inherited, SET ROLE and role-grant
authority without a global catalog scan. `INHERIT` or `NOINHERIT` alone is accepted when no membership
exists. Role attributes such as CREATEDB/CREATEROLE are distinct from inherited object privileges;
SET ROLE reachability is separate again. Runtime-to-relay membership remains independently forbidden.

Runtime, Producer, Recovery, DR and Archive all check this one relay posture after the shared fencing probe,
before any profile-specific early return. Extra relay attributes/memberships are rejected through
the existing closed storage-contract categories. The relay check reports `RelayRole`; the preceding
shared fencing probe reports `Functions` for relay SUPERUSER or runtime-to-relay membership.
The external operator must correct the role before reconnecting. This is connection admission, not continuous role-drift monitoring; existing runtimes must be stopped/replaced by their
owner when external role provisioning changes. No library operation executes production ALTER ROLE,
REVOKE or migrations, and no permissive compatibility mode is provided.

Role semantics reference: [PostgreSQL 16 acl.c](https://github.com/postgres/postgres/blob/REL_16_STABLE/src/backend/utils/adt/acl.c)
(`pg_has_role` and membership traversal). The PG TLS suite exercises attribute drift and direct/indirect
MEMBER/USAGE/SET capability combinations, then reconnects after restoring each fixture.

Construct `PgRuntime::connect(config, timer, storage)` with the same monotonic `ExecutionTimer` used by the
consumer/relay. `PgInboxStore` takes a core `LeaseRenewalPolicy`; `PgOutboxStore<R>` takes a
`DeliveryBudget`. Each store owns its policy and the runtime reads it through the port: there is
no separate runtime TTL or renewal setting to mismatch. Use `local_tx` to bind repositories and Outbox append to one transaction.
`PgConsumerEffect<P>` returns a core terminal disposition or a redacted handler/infrastructure
failure; only the adapter creates commit evidence. TLS always uses VerifyFull with explicit CA;
plaintext and transport fault seams are opt-in integration test features, not production modes.

Readiness failures expose `PgStorageContractFailure` closed categories (policy, roles, columns,
constraints/defaults, ACL, RLS or definer functions), without object names or credentials. The
external migrator/operator corrects that category and reconnects. Authentication and missing
database errors are permanent configuration failures; permission denial during the catalog probe
is a storage-contract failure, while runtime permission denial remains a non-retryable operation
error. Transaction stages log only the phase, classification and redacted source.

## Partition allocation and SQL callers (#2422)

Every ordered writer first calls `tx.prepare_outbox_partitions(&partitions)` with its complete
`PartitionIdentity` set, including identities used by other writers/domains in the same transaction.
A SQL transaction that both appends ordered output and releases an ordered source head must include
the source in this set and prepare before locking the source. An incomplete declaration rejects the
handoff with PZ002. A standalone handoff takes its allocator without waiting while holding the source. Contention
rolls the transaction back with PostgreSQL 55P03 (transient). Retry with the original token and
deadline, or recovery version. A successful standalone handoff closes ordered admission in
that transaction. The Rust relay retains the original claim and retries only the database settlement
after a confirmed rollback caused by this contention, within the original operation deadline.
A combined operation can wait for all its allocators up front through prepare.
Prepare before companion business locks when those identities are known. An empty set acquires
nothing; one nonempty set may be declared per tenant transaction. Duplicate entries are deduplicated;
repeated or expanded declarations and undeclared ordered append fail closed. Unordered messages
need no declaration. Runtime provenance validation remains mandatory for companion operations.

The database owns both membership and order. `outbox_partitions` stores the last allocated ordinal
and a PostgreSQL-issued `prepared_by` transaction ID. Preparation sorts exact domain/key identities
with `C` collation before creating or locking any allocator rows. Updating the preparation marker
holds each row through commit/rollback. Append requires that current-transaction marker, increments
the counter and inserts the message atomically. Rollback also rolls back preparation and allocation.
Allocator rows are retained; no cleanup worker or reset API is provided. `partition_seq` is unique
and increasing within a partition, but is not promised gapless. Global `seq` is only a row identity
and DR reference: its cache settings cannot change the partition predecessor relation.

The same protocol is available to non-Rust clients inside their tenant/fence-bound transaction:

```sql
-- The trusted host has bound tenant, storage target/lineage, epoch and statement timeout.
SELECT rss_transactional_messaging.prepare_outbox_partitions(
  '[["orders","device-42"],["orders","device-17"]]'::jsonb);
-- Bind core message-wire-v1 bytes and transport; no external digest or private envelope.
SELECT rss_transactional_messaging.append_outbox($1::bytea,$2::jsonb);
-- Result: inserted | already_present | conflict. Commit/rollback remains caller-owned.
```

The SQL function strictly decodes the public core [message byte contract](../transactional-messaging/message-wire-v1.md),
derives row/envelope identity and calculates SHA-256 over those exact bytes. Transport is a separate
object containing exactly `trace` and `tenant_authority` (string or null). It preserves
same-ID fingerprint conflict semantics, and cannot be bypassed by runtime table INSERT or allocator
mutation. Fingerprinting remains owned by the core format; SQL does not introduce a second digest
algorithm. Direct SQL callers must keep the trusted transaction context fixed, resolve statement
errors with rollback, and enforce their operation deadline. These credentials are not an arbitrary-SQL
sandbox. Claims continue respecting live leases, retry windows, unresolved DLQ heads and DR progress.
Replay decodes the protected original, prepares its partition, then uses this same append function.

The Rust transaction view keeps only failure/reuse state, not a second partition collection.
Failed/cancelled admission prevents commit even if a callback swallows its error. Rust restores
admission only after Inserted/AlreadyPresent; fingerprint Conflict also prevents commit. SQL callers
receive the closed conflict result and must roll back the associated business transaction.
Consumer effect savepoint rollback releases allocator changes and disables further Outbox use of
that view while allowing the legitimate rejection receipt/DLQ to commit. Successful release retains
locks until outer transaction settlement.

Only fresh installation is supported. `MIGRATION_SQL` contains each current object once;
there is no historical upgrade chain, data backfill or old-schema runtime. The external owner
installs into a new component schema, provisions roles, then admits the runtime.
Schema admission checks allocator structure, collation, RLS, constraints, function signatures and
least privileges. Existing runtimes must be replaced when provisioning changes.

## Resource ownership and shutdown

The default adapter has no `rss-runtime` dependency. A Tokio-based host can connect, use
`local_tx`, and call `runtime.close().await` directly. `PgRuntime` builds and owns its pool;
`PgTransaction` remains the only transaction lifecycle owner. A shared pool cannot substitute
for sharing the same transaction with repositories and Outbox.

Stop admitting work before closing. The first poll of `close()` stops pool admission and wakes
waiting acquisitions with a closed-pool error classified as `Permanent`: the same runtime cannot
reopen, so retrying acquisition is not useful. Already acquired transactions retain their own
operation deadlines and settlement authority. The future waits for pooled connections to be
released and closed; `is_closed()` only reports that admission has stopped. Repeated and
concurrent closes are safe. Cancelling the wait leaves admission closed, and another call can
continue waiting. Dropping handles does not guarantee graceful cleanup.

SQLx 0.9.0 supplies the corrected pool drain implementation; companion repositories must use
that same SQLx version for borrowed connection types.

The host owns the shutdown budget and wraps `close()` in its own timeout. No additional adapter
shutdown timeout is created. For optional RSS lifecycle integration, explicitly enable:

```toml
rss-transactional-messaging-postgres = { version = "=0.1.0", features = ["rss-runtime"] }
```

This implements `rss_runtime::ManagedResource` for `PgRuntime`; its `shutdown()` delegates to
`close()`, with the budget supplied by `ShutdownStack`. The previous default trait implementation
is removed: existing managed consumers must opt in. The `integration` test feature does not
activate this bridge, and neither feature changes transaction or tenant guarantees.

## Typed companion composition

This compile-checked example keeps SQL in trusted companion repositories. The application handler
only receives a typed repository port. `application_receipts` is a consumer-owned business table,
not part of the adapter migration. The caller supplies core-issued operation deadlines and a
shared monotonic timer; the adapter never creates new sub-operation timeouts.

The example's Rust 2024 consumer declares all three direct dependencies:

```toml
[dependencies]
rss-transactional-messaging-postgres = "=0.1.0"
rss-transactional-messaging = "=0.1.0"
sqlx = { version = "=0.9.0", default-features = false, features = ["postgres", "runtime-tokio"] }
```

`compose` borrows the caller's timer and clones its shared time domain into the adapter;
the caller retains that same timer to pass to `consume_once` or `relay_once`.

```rust,no_run
use std::sync::Arc;
use rss_request_context::ExecutionTimer;
use rss_transactional_messaging::{
    message::{MessageEnvelope, MessageId, MessagingDomain},
    outbox::{AppendOutcome, OutboxWriter, PendingMessage},
    policy::{DeliveryBudget, OperationDeadline},
    transaction::{LocalTxAttempt, TerminalDisposition},
};
use rss_transactional_messaging_postgres::{
    PgConfig, PgRuntime, PgTransaction, PgError, PgOutboxStore,
    PgConsumerEffect, PgConsumerEffectFailure, PgConsumerTx,
};

trait Receipts {
    fn record(&mut self, id: &MessageId) -> impl Future<Output = Result<(), PgError>> + Send;
}
struct PgReceipts<'a, 'tx>(&'a mut PgTransaction<'tx>);
impl Receipts for PgReceipts<'_, '_> {
    async fn record(&mut self, id: &MessageId) -> Result<(), PgError> {
        let id = id.as_str().to_owned();
        let tenant = self.0.tenant_id().to_string();
        self.0.with_connection(move |connection| Box::pin(async move {
            sqlx::query("INSERT INTO application_receipts(tenant_id, message_id) VALUES ($1::uuid, $2)")
                .bind(tenant).bind(id).execute(connection).await?;
            Ok(())
        })).await
    }
}
async fn application_handler(repo: &mut impl Receipts, id: &MessageId) -> Result<(), PgError> {
    repo.record(id).await
}
struct Effect;
impl PgConsumerEffect<Vec<u8>> for Effect {
    async fn apply(&self, tx: &mut PgTransaction<'_>, message: &MessageEnvelope<Vec<u8>>,
        _deadline: OperationDeadline) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        application_handler(&mut PgReceipts(tx), message.id()).await
            .map_err(PgConsumerEffectFailure::infrastructure)?;
        Ok(TerminalDisposition::Succeeded)
    }
}
async fn compose<C: ExecutionTimer + Clone + 'static>(config: PgConfig, timer: &C, storage: rss_transactional_messaging::fence::StorageIdentity,
    domain: MessagingDomain, budget: DeliveryBudget) -> Result<(Arc<PgRuntime>, Arc<PgOutboxStore<()>>, PgConsumerTx<Effect>), PgError> {
    let runtime = Arc::new(PgRuntime::connect(config, timer.clone(), storage).await?);
    let outbox = Arc::new(PgOutboxStore::new(runtime.clone(), domain, budget)?);
    let consumer = PgConsumerTx::receipt_only(runtime.clone(), Effect);
    Ok((runtime, outbox, consumer))
}
async fn close(runtime: &PgRuntime) {
    // The caller applies its remaining shutdown budget around this future.
    runtime.close().await;
}
async fn append(runtime: &PgRuntime, store: Arc<PgOutboxStore<()>>,
    binding: rss_transactional_messaging::fence::ExecutionBinding, message: MessageEnvelope<Vec<u8>>, deadline: OperationDeadline) -> LocalTxAttempt<AppendOutcome, PgError> {
    runtime.local_tx(binding, deadline, move |tx| Box::pin(async move {
        tx.prepare_outbox_partitions(&message.metadata().partition().cloned().into_iter().collect::<Vec<_>>()).await?;
        // Consumer-owned repository writes use this same prepared tx before append.
        store.append(tx, PendingMessage::new(message)).await.map_err(Into::into)
    })).await
}
```

## Durable publication readback

Companion repositories may call `PgOutboxWriter::is_published(tx, domain, message_id, fingerprint)` on
an already appended message. It uses the transaction tenant, explicit persisted domain and exact
authored fingerprint. Readback may cross the store's relay domain; append/claim remain bound to
the configured domain. Both append and readback require a transaction minted by this same
PgRuntime. Companion stores can use `validate_transaction` to enforce that binding at every
entry point. Private provenance is minted by local/consumer transactions, never supplied by a
caller; the comparison is a runtime enforcement, not proof against malicious trusted SQL. Only durable published settlement returns true; pending, publishing and dead-letter
return false. Missing rows, corrupt state and changed identity fail closed. This is not device
receipt or execution evidence, and the method neither settles an outbox nor changes its schema.

## Historical source ledger

Source: `baseline/pre-community-core-20260902`.

| Source | Disposition and reason |
| --- | --- |
| `cotx/settlement.rs` | Keep borrowed connection lease and ACK-only reuse; use core `LocalTxAttempt`, remove duplicate outcome enums and product metrics. |
| `pool.rs` | Retain pool lifecycle, TLS verification and bounded acquisition; replace product probes with own-schema/effective-permission checks. |
| `inbox.rs`, `cotx/eventing.rs` | Adapt claim/reclaim, lease CAS and receipt to core identities and fingerprint. |
| `outbox.rs`, `outbox/settlement.rs`, migrations 0057/0060/0064/0066 | Retain atomic claim, frozen retry window, partition head gate and closed settlement; dedicated schema and core digest replace product metadata. |
| `consumer_tx.rs` | Retain private commit proof and atomic effect/receipt; remove Audit/Settings handlers in favor of trusted static effect. |
| Product migration execution, CDC, reconcile, fault-matrix product combinations | Exclude: products own deployment and production workflows; the current installation SQL remains library-owned. |

Receipt retention must strictly exceed the configured automatic window plus safety margin. No
automatic cleanup or CDC is supplied. Explicit recovery supplies application DLQ, redrive and resolve. A dead-letter partition
head continues blocking its successors.

## Explicit message recovery

Enable `recovery` to consume `rss-transactional-messaging-recovery`. `PgConsumerTx::receipt_only`
selects ordinary terminal receipts. `PgConsumerTx::with_recovery(effect, capture)` selects atomic
protected dead letters; obtain `PgRecoveryCapture::new(runtime, protector, deadline)` first.
Both use the same transaction implementation. The former `new` constructor is removed.

Capture occurs only after verified ingress and rollback of a rejected business effect, in the same
transaction as the terminal Inbox receipt. Protection/storage failure prevents terminal commit.
Configure an `rss-data-protection::Aead` implementation with external key ownership; no default key
or identity provider is installed. Capture roles need SELECT/INSERT on `consumer_dead_letter`.
An existing terminal Inbox receipt with no saved payload is not retroactively replayable.

Create the opaque operator store with `PgRecoveryStore::connect(config, timer, storage, protector)` after
provisioning its privileges. Each query, mutation and receipt read supplies its own explicit
`ExecutionBinding`, alongside the authorized request. The store privately owns the same PG pool/transaction implementation;
it has no runtime, pool, raw SQL, Deref or generic transaction accessor. Ordinary `PgRuntime::connect`
continues to reject operator UPDATE rights. Provision the operator using the single
[maintenance grant contract below](#consumer-archive-schema-and-roles); ordinary consumer
roles do not receive these privileges automatically. Every operation consumes library-bound
product authorization. RLS remains forced; runtime/maintenance logins must not own tables, bypass
RLS or inherit the relay role. Products provision roles and decide authorization.

Install the complete current schema through `MIGRATION_SQL`; role provisioning and execution
remain external. Recovery operates on current-format durable records.

New-ID replay preserves authored facts and appends at the partition tail, using the same canonical
Outbox append logic. Transport authority/trace are omitted; the product's publisher/ingress adapters
supply fresh transport context. Replay follows the original route, not a single consumer group.
Same-ID redrive never resets the original deadline. Expired resolution writes `resolved`, which
unblocks successors but never passes `is_published`. Compensated resolution requires a same-tenant
published message whose authored causation identifies the target; products judge business adequacy.

Successful operation receipts and state changes commit together. Only the same OperationId may
revisit its existing receipt. A new operation that reuses any existing replay MessageId is a conflict;
a unique database constraint also prevents multiple operation receipts claiming that identity.
`Error::Store(StoreFailureKind)` retains transient/permanent/ownership-lost/invariant classification
without provider text; classification never substitutes for transaction certainty.
Call `PgRecoveryStore::close` to stop admission and drain its private pool under the host's shutdown budget. `LocalTxAttempt` distinguishes
confirmed rollback, failed rollback and commit uncertainty. Read the exact operation receipt after
an uncertain commit; absence is not proof of rollback. The library never blindly repeats a mutation.
`rss_transactional_messaging_recovery::execute` accepts core `ExecutionDeadlines`: mutation uses the
operation cutoff, and receipt readback uses the reserved settlement cutoff from the same clock
observation. It performs one mutation and never resets the total budget.

## Consumer archive schema and roles

Fresh installation uses the single `MIGRATION_SQL` artifact. Provision fixed LOGIN scopes where
selected and complete the execution binding and grants below before admitting traffic.
Runtime admission checks the current installation, including the canonical scope and Outbox
candidate/claim definitions. Every archive function uses
`search_path=pg_catalog,rss_transactional_messaging,pg_temp`, preventing temporary relation/type
shadowing. The startup probe rejects unsafe paths, including drift of the internal helper.
Recovery probes require nullable HOT capsule content. Grant the recovery operator only
UPDATE(recovery_version) on `consumer_dead_letter`, including through inherited roles.
The complete additional maintenance grants are UPDATE(status,recovery_version,lease_token,lease_until,retry_after)
on `outbox` and SELECT/INSERT on `recovery_operations`, together with base read/execute permissions.
Table-wide Outbox UPDATE, ordering-field UPDATE, INSERT and sequence privileges are rejected.

`PgArchiveRepository` uses a separate, private pool and an archive-only role. The external migrator
owns tables/functions and executes installation. Give the workload role schema USAGE and SELECT on
`consumer_dead_letter`, `archive_jobs`, `archive_objects`; grant EXECUTE only on `archive_claim`,
`archive_prepare`, `archive_record`, `archive_purge`, `archive_missing`, `archive_fault` with their
migration-defined signatures. Do not grant `archive_fence`, schema CREATE, table writes, role-owner
membership, SUPERUSER or BYPASSRLS. Function ownership must remain with the trusted component
migration owner. The receipt-writer credential is a trusted verifier capability, not a generic
operator credential; products must keep it away from untrusted arbitrary SQL execution.

Claim/replay/purge share source-first locking. Each new exact archive request increments recovery
revision and fences older requests; retries reuse the same OperationId/digest. The lease duration is derived from the current operation budget
and may be resumed after expiry. Zero budgets return `Deadline`; budgets outside the PostgreSQL
interval or statement-timeout range are rejected. Interrupted jobs resume with the same exact request. A live competing lease returns `Busy`; a request/version mismatch
returns `Conflict`, while a stale worker produces the distinct `LocalTxAttempt::Fenced` settlement. A hold is persisted even when no object work is performed. Later
hold/release decisions require the current source revision. Policy changes cannot retroactively
restore already-purged HOT content.

Only verified, matching, sufficiently retained objects permit HOT removal. Prepared ciphertext is
removed upon receipt commit or superseding an expired generation. Object coordinates, original source
rows, Inbox/Outbox and recovery operation receipts remain. The product owns lifecycle expiry; the
library has no S3 deletion port and never removes recovery idempotency evidence during reconciliation.

The archive startup probe checks exact column types/nullability, constraints, defaults, RLS policies,
indexes and effective role privileges. The entire component namespace effective EXECUTE set must
match the archive allowlist; direct, inherited, PUBLIC and overloaded grants are checked. Drift returns `StorageContract`. Receipt readback prioritizes
persisted integrity faults over earlier verified/purged progress. Expired generation scans persist
`last_checked` within the claim transaction to rotate their bounded batch fairly.


## Message disaster recovery and execution fencing (#2303)

Every runtime, recovery operator and archive repository fixes only its `StorageIdentity` (physical
restore target and externally established lineage). The bounded pool is shared across tenants;
creating or discarding an operation binding neither creates nor closes a pool.

`ExecutionBinding::new(storage, tenant, epoch)` selects one operation's exact coordinates.
Pass it to `local_tx`, Inbox claim/read, relay claim/wakeup/dead-letter queries, recovery and archive
operations. The trusted ingress validator supplies it through `challenge.verified(binding)` for
each message. Claims retain that identity through execution, renewal and settlement; no API
implicitly discovers or adopts the database's latest epoch. A host can admit a newly provisioned
tenant or explicitly select a new epoch using the same runtime. Bindings are coordinates, not
product authentication or authorization.

The external installer executes `MIGRATION_SQL` and must provision the singleton `storage_lineage` row with
nonzero 16-byte target/lineage identifiers and each `tenant_epoch` row with a positive epoch before
admitting traffic. Supply these values from independently verified restore/deployment evidence.
During physical restore, install the externally selected new lineage before allowing workers back.
An old snapshot plus matching old credentials cannot prove that restore happened: fencing cannot
replace that external isolation and lineage installation step. These identifiers are coordinates,
not authentication secrets; database credentials and the product authorizer remain trusted.

All execution roles require `EXECUTE ON FUNCTION rss_transactional_messaging.check_execution()`.
Grant the current Outbox signatures:

```sql
GRANT EXECUTE ON FUNCTION
 rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint),
 rss_transactional_messaging.next_outbox_wakeup(uuid,text),
 rss_transactional_messaging.outbox_lease(uuid,bigint,uuid,bigint,bigint,uuid),
 rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text),
 rss_transactional_messaging.prepare_outbox_partitions(jsonb),
 rss_transactional_messaging.append_outbox(bytea,jsonb)
TO application_runtime;
```

A separate DR operator role gets schema USAGE and EXECUTE on `check_execution()`,
`apply_dr(uuid,bytea,text,jsonb,jsonb,bigint)` and `read_dr(uuid,bytea)`. Give it no direct table writes,
relay ownership or inherited privileged roles. `PgDrStore::connect(config, timer, storage)` verifies
this contract; ordinary runtime profiles reject DR application authority. Migration owners administer
lineage/epoch provisioning; application roles cannot write the control tables.

For recovery, construct and product-authorize a bounded `recovery::dr::Plan` (1–1024 exact members) with target,
lineage, expected tenant epoch, operation identity and both restore-evidence digests. Application
atomically compares the epoch, advances it by one, installs the selected members and writes the
exact receipt. After a crash, an operator on the same storage can retry the exact authorized
plan or query its receipt/progress. The plan supplies storage, tenant and expected epoch; SQL
checks the plan's expected epoch separately before any first application. Identical retries read the
receipt even after the epoch advances;
conflicting digests fail. The shared transaction fence is acquired before message/archive locks,
so cutover waits for already admitted old transactions; subsequent stale work is fenced.

Database-ahead recovery requires retained Published Outbox facts with matching fingerprints and
recovery versions inside their original delivery window. It retains the Published fact and tracks
DR delivery separately. The existing Outbox relay publishes the same envelope/MessageId; it never
extends the deadline or fabricates a broker acknowledgement. Pending DR members participate in
partition ordering; an expired member blocks its partition. A later epoch supersedes unfinished
members, retaining their historical progress.

Broker-ahead members name the complete tenant/message/group/contract and fingerprint. Ordinary
verified ingress and ConsumerTx remain the only route to terminal receipts; their real effects,
Inbox terminal and matching DR completion commit together. The library does not move broker cursors.
Archive claims and verified object receipts are generation-bound too: an older S3 inspection cannot
permit HOT purge after cutover; a new claim must inspect the immutable object again.

Products own physical database/broker restore, evidence authentication, ingress/cursor control,
worker replacement and orchestration. No Saga, projection or reconcile reset is implied.

Source provenance: historical extraction uses commit
`5b63e10a1b396b0ff70b7d1e6e55db296cd7a891`; transaction ownership was checked against
[SQLx v0.9.0 transaction.rs](https://github.com/launchbadge/sqlx/blob/v0.9.0/sqlx-core/src/transaction.rs)
and row-lock/trigger behavior against PostgreSQL REL_17_STABLE `heapam.c` and `trigger.c`.

Each relay claim, scheduling hint and dead-letter query selects one explicit tenant binding.
A fenced target returns ownership lost; the host selects other tenants through separate calls.
`relay_once(binding, ...)` is the dynamic scheduling entrypoint. `RelayWorker::run(binding, token)`
and its managed registration retain one host-assigned task identity, with the existing polling,
retry and cancellation/drain behavior. Neither the store nor worker constructor maintains a tenant
list. The consumer worker instead obtains a binding from trusted ingress for each delivery.
The definer role may lock the external storage witness through `UPDATE(singleton)`; the checked
singleton key permits a no-op only, and neither `target` nor `lineage` is writable by that role.


The DR operator also applies the explicit `PlanAction::Terminate` through the same `apply_dr`
transaction. It locks the tenant epoch, checks the exact current recovery operation/digest, inserts
a linked termination receipt and advances the epoch once. It neither rewrites member evidence nor
changes Published rows or their deadlines. Historical queries project Terminated for unfinished
members, preserving Completed and any durable block reason. The `dr_plan_action` constraint and
same-tenant foreign key enforce the recovery/termination row shapes; `dr_member_block_shape` and
`dr_member_reason` forbid a blocked row without a closed reason. Startup probes reject drift.

Use an exact-authorized termination when a blocked plan must stop, including an all-expired plan.
Supply new operation bindings for the committed epoch before resuming work on the existing pool. Normal successors can
then proceed because the old DR partition barrier has lost execution authority. The original
same-ID deadline is never extended; product policy decides whether later new-ID recovery is needed.

## Outbox writer and relay capabilities

Import `outbox::OutboxWriter` for append and
`outbox::OutboxRelayStore` for delivery. The ports have no inheritance relationship; `Transaction`
belongs only to the writer, and `Claim`, `PublishReceipt` and `DeliveryBudget` only to the relay port.
`PgOutboxStore<R>` implements both for combined consumers; its private `PgOutboxWriter` owns the
single admission path. Append-only consumers use `PgOutboxWriter` directly and remove receipt and
budget parameters. There is no compatibility alias or deprecation bridge. Existing persisted rows,
fingerprints, execution fencing and transaction outcomes are unchanged.

The `rss-examples` `outbox-writer` binary is a real producer-ACL consumer. It verifies business and
Outbox commit/rollback through the public API. The independent source/artifact runner executes it
without AMQP or messaging-runtime dependencies and separately compiles a relay-only provider.

Provision EXECUTE on `append_outbox(bytea,jsonb)`; no runtime role may execute the private
frame reader/decoder. Startup rejects unverified append entrypoints, missing decoder functions,
changed ownership/search paths or leaked decoder EXECUTE.


### Same-database local projection

With `recovery`, `PgLocalProjection` consumes a fixed source domain and group on the
`PgRecoveryCapture` runtime. `project_batch(binding, ...)` reserves available runtime capacity, claims multiple
partition heads in one provider call, and validates each exact route/contract with the mandatory host validator.
The source claim, trusted ingress execution identity and Inbox claim must agree completely. A host
identity mismatch preserves the source for recovery rather than declaring its content a dead letter.
The writer seals tenant, domain, message ID, partition and partition sequence independently of the
body. With an intact header, corrupt content settles under its original lease as a source dead
letter (or blocks just the DR member). The local stream emits `SourceCorrupt` with the original
ID before ingress. Broker relay exposes only verified messages to the publisher. Recovery exposes
the sealed header, forbids redrive and permits authorized resolution after the original deadline.
A broken header seal fails the claim transaction. The claimed generation records the bound
consumer group only at local settlement with a matching terminal Inbox fact. Recovery requires
that evidence on the ordinary source or exact DR member. Broker settlement, quarantine and
automatic expiry cannot prove a local effect receipt.
Each admitted event runs concurrently in its own transaction. The claim deadline covers capacity
waiting and acquisition; each event starts its own execution budget, shared by all of its substeps.
The batch returns an identity-bearing result per event and never fails fast after claiming. Empty
results mean no candidates. Cancelling the batch does not prove rollback or undo completed events.
The provider
renews both leases while running the effect, and commits the effect, Inbox receipt and source
Outbox terminal state together. The effect uses `PgConsumerEffect`; it borrows the original
transaction and never commits. No broker publisher receipt or second successful settlement is
manufactured. Other databases and independently supplied claims are not accepted by this API.

The external migrator calls `grant_consumer(connection, role)` for the service login and
additionally grants protected dead-letter capture plus the effect's narrowly required tables/functions.
Connect with `PgRuntime::connect_consumer`, construct captures sharing that runtime, then await
`PgLocalProjection::new` for each domain/group/effect. Producer permissions, including SET-accessible
grants, are rejected. One login and pool can serve multiple local projections and ordinary broker relay.
For each tenant/domain, the host selects one delivery path: ordinary broker relay or local projection
with one logical consumer group. Each source has a single lease and terminal state; different groups
or broker/local paths compete for it rather than receiving independent copies. Workers of the same
group can run concurrently. Independent deliveries require explicit host routing to separate sources.

Consumer authority is service-wide: a trusted service with consumer privileges and native SQL access
can consume across domains and perform local settlement when it holds a valid source lease and a
matching terminal Inbox receipt. Domain and group remain application routing and receipt identities,
not per-domain database authorization boundaries. Tenant RLS, host-bound tenant context and execution
fencing still apply. Local settlement takes the group from the original Inbox claim or verified receipt;
ordinary broker settlement carries no group and cannot establish local projection evidence.

`PgProjectionOutcome::Attempt` contains a component-issued pair. Consume `into_parts()` and
fold the canonical `TransactionOutcome`: its committed branch retains the provider proof and
terminal settlement, and rollback-failed remains distinct from commit-unknown. The accompanying
opaque original identity is available to resolve either uncertain state. Rejected effects are
rolled back to the consumer savepoint before protected rejection evidence, Inbox rejection and
Outbox dead-letter state commit together. Invalid ingress retains its source as a dead letter
without executing an effect. Confirmed failures schedule the existing bounded Outbox backoff;
uncertain transactions retain their claims for durable recovery. `resolve` reads both terminal
facts in one snapshot and returns a private receipt only when they agree. An absent fact is not
rollback evidence or permission to execute the effect again.

The shared runtime must have at least two pool connections. A runtime-wide permit bound reserves
one connection for renewal across all local projection handles; acquire a permit before claiming
a source. Use a dedicated worker runtime rather than sharing long-lived unrelated transactions.
Hosts own bounded concurrency, cancellation, notification hints, `next_wakeup` waiting and
periodic recovery scans. No worker is spawned by this adapter. Dead letters remain visible via
`has_dead_letters` and the existing recovery owner; delivery expiry never silently deletes them.

### Broker relay/consumer grants

Use `PgRuntime::connect_consumer` for a worker that relays existing Outbox rows and settles Inbox
but must not author messages. The migration owner calls `grant_consumer(connection, role)` to
install only this profile's permissions; it does not create roles or revoke unrelated grants.
Startup requires producer function EXECUTE to be absent from the worker and all SET-accessible
roles. Existing full `connect` remains for hosts that also produce, while `connect_producer`
requires neither Inbox nor relay rights. All profiles preserve storage/tenant execution fencing.

`PgOutboxStore::has_dead_letters` provides a bounded, domain/tenant-scoped read of unresolved
isolation evidence. It does not resolve records or choose host admission policy.

`project_batch` returns a borrowed stream after claiming. Poll it continuously to drive effects and
consume each result as it completes; each completion releases its runtime slot. To refill capacity,
the host polls new claims alongside outstanding streams. Stop claiming and drain existing streams
on shutdown. Dropping a stream is cancellation, never proof of rollback or successful settlement.

Inbox/Outbox lease TTLs accept positive whole milliseconds representable in PostgreSQL's signed
64-bit microsecond interval (at most 9223372036854775 milliseconds), with checked timestamp addition.
Per-operation statement/lock timeouts separately require at most i32::MAX milliseconds.
`PgArchiveRepository::with_retired_scan_limit(1..=1024)` selects the expired-generation scan budget;
its default remains 64 and it does not alter request authorization or digest identity.

### Bounded claim work and Published body retention

Use `PgOutboxStore::with_scan_budget` or `PgLocalProjection::with_scan_budget` with
`PgOutboxScanBudget::new(headers)` (1–1024 headers). The window may be smaller
than claim capacity. The default from #3281/#3288 is `clamp(4 * capacity, 64, 1024)`.
SQL callers supply both limits to `claim_outbox(tenant, domain, capacity, scan_budget, ttl_ms)`.
Each indexed lane reads at most the remaining budget before the merged window is capped;
the current DR plan has its separate 1024-member bound. Generation-index seeks check the earliest retry time in up to five distinct generations.
A current generation or a future retry cannot prove historical work is due. An inconclusive
lookahead falls back to the bounded header window with paced retries.
Each sweep binds its execution epoch, lineage and upper eligibility time. A new generation starts a fresh sweep. A full window advances the tenant/domain cursor.
A capacity stop preserves the window entrance because source lock order can differ from eligibility
order. Reaching the end clears the cursor so the next sweep can revisit skipped heads.
Cursor contention permits opportunistic source claims with `SKIP LOCKED`. Partition order
and DR barriers remain authoritative.

An empty `Continue` batch indicates committed forward progress past lock contention or toward time-eligible historical work. The default worker runs up to
eight of these scans before a 100ms pause. An empty `RetryLater` requests a short pause after
contention or a fruitless sweep. `Complete` permits the normal idle interval. Caller-driven relay
and local Projection expose this action before the batch is consumed. A Projection batch
reports an exact remaining stream size so the host can immediately release surplus reservations. `next_wakeup` is a time hint.

`PgPublishedBodyMaintenance` owns a separate private pool. The host explicitly authorizes
the tenant and retention policy, chooses the original-deadline cutoff and schedules sweeps.
Grant its dedicated login schema USAGE and EXECUTE on `check_execution()` and
`reclaim_published_bodies(bigint,bigint,integer,bigint)` only (the installation's public scope
helpers remain available). Ordinary runtime, producer, consumer and recovery profiles
reject this capability. Do not grant table writes or role-owner membership.

Call `reclaim(binding, PublishedBodyRetention::new(before_us, after_seq, limit, verify_bytes)?, deadline)`
with 1–1024 candidates and a positive logical payload byte budget (up to i64::MAX).
Start at zero. Resume a CandidateLimit page at `next_seq`. A ByteLimit page leaves the
first body that did not fit ahead of this coordinate. Choose at least `required_bytes`
for the next page. Complete ends this sweep. Start a later sweep at zero to revisit
skipped rows. `verified_bytes` measures logical payload bytes hashed in the transaction. The
shared execution fence, original deadline and current unfinished DR members restrict
release even when the host's cutoff allows it. Append seals body and authored-evidence digests. Release verifies these digests under the source lock and atomically marks the body retired; cold evidence verifies the retained seal. Successful release clears the body.
Fingerprints, authored metadata, terminal state, original deadline, recovery version and
coordinates remain available for same-ID replay/conflict checks, projection readback and
compensation evidence. No body is restored by duplicate append.

Counts describe this committed transaction, not a durable operation receipt. Cancellation
or uncertain commit does not prove rollback; repeat the same page safely without treating
its counts as an exactly-once accounting total. Logical release does not immediately
shrink PostgreSQL files: VACUUM and storage reuse remain the external database owner's job.

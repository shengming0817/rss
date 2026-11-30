use super::*;
use rss_audit_postgres::{ScopedWriter, WriterGrant};
use sqlx::Row;

const PLAIN_ID: &str = "5fc241ff-2587-4477-8e63-55151231a431";
const LEDGER_ID: &str = "3a774830-84f9-42d3-93e0-61ceec745107";

#[expect(
    clippy::cognitive_complexity,
    reason = "Exercise the same committed and rolled-back business transactions under both physical credentials."
)]
pub(super) async fn run(
    admin: &PgPool,
    fixture: &testkit::PgTlsFixture,
    plain: &PgAudit,
    ledger: &PgAudit,
    control: &Control<'_, TestClock>,
) -> anyhow::Result<()> {
    let mut tx = admin.begin().await?;
    sqlx::raw_sql("CREATE ROLE \"ScopedPlain\" LOGIN PASSWORD 'fixture-password'; CREATE ROLE scoped_ledger LOGIN PASSWORD 'fixture-password';
        CREATE SCHEMA rss_audit_crypto AUTHORIZATION audit_owner; CREATE EXTENSION pgcrypto WITH SCHEMA rss_audit_crypto;
        SET LOCAL ROLE audit_owner").execute(&mut *tx).await?;
    sqlx::raw_sql(rss_audit_postgres::SCOPED_SQL)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(rss_audit_postgres::SCOPED_LEDGER_SQL)
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql("GRANT USAGE ON SCHEMA rss_audit_writer TO \"ScopedPlain\",scoped_ledger;
        GRANT EXECUTE ON FUNCTION rss_audit_writer.profile(uuid,uuid,boolean) TO \"ScopedPlain\",scoped_ledger;
        GRANT EXECUTE ON FUNCTION rss_audit_writer.plain_append(uuid,uuid,bytea),rss_audit_writer.plain_receipt(uuid,uuid,bytea) TO \"ScopedPlain\";
        GRANT EXECUTE ON FUNCTION rss_audit_writer.ledger_head(uuid,uuid),rss_audit_writer.ledger_append(uuid,uuid,bytea,bytea,bytea,bytea),rss_audit_writer.ledger_receipt(uuid,uuid,bytea) TO scoped_ledger;
        RESET ROLE; GRANT INSERT ON public.business_changes TO \"ScopedPlain\",scoped_ledger; GRANT SELECT,INSERT ON rss_transactional_messaging.consumer_dead_letter TO \"ScopedPlain\",scoped_ledger").execute(&mut *tx).await?;
    tx.commit().await?;
    for (role, id, store, enhanced) in [
        ("ScopedPlain", PLAIN_ID, plain, false),
        ("scoped_ledger", LEDGER_ID, ledger, true),
    ] {
        let source = if enhanced {
            "scoped-ledger"
        } else {
            "scoped-plain"
        };
        let seed = prepare(
            event(tenant()?, source, "accepted", vec![1])?,
            Timepoint::try_from(33_i64)?,
        )?;
        let grant = WriterGrant::plain(
            id.parse()?,
            seed.identity().source().clone(),
            seed.action().clone(),
        );
        let grant = if enhanced {
            grant.with_ledger(auth()?, &[73; 32])?
        } else {
            grant
        };
        let mut tx = admin.begin().await?;
        grant_consumer(&mut tx, role).await?;
        grant.install(&mut tx, role).await?;
        tx.commit().await?;
        let runtime = consumer_runtime(fixture, role).await?;
        let writer = ScopedWriter::new(grant, write_budget()?);
        let startup = writer.clone();
        runtime
            .local_tx(execution()?, deadline()?, move |tx| {
                Box::pin(async move {
                    startup.validate_in(tx).await?;
                    Ok(())
                })
            })
            .await
            .fold(Ok, Err, Err, Err, Err, Err)?;
        if !enhanced {
            sqlx::query("ALTER TABLE rss_audit_writer.grants DROP CONSTRAINT grants_login_key")
                .execute(admin)
                .await?;
            let check = writer.clone();
            let admitted = runtime
                .local_tx(execution()?, deadline()?, move |tx| {
                    Box::pin(async move {
                        Ok(matches!(
                            check.validate_in(tx).await,
                            Err(Error::Admission(_))
                        ))
                    })
                })
                .await
                .fold(Ok, Err, Err, Err, Err, Err)?;
            assert!(admitted);
            sqlx::query("ALTER TABLE rss_audit_writer.grants ADD UNIQUE(login)")
                .execute(admin)
                .await?;
        }
        raw_boundary(fixture, role, id, &seed, enhanced).await?;
        let (a, b) = tokio::join!(
            stage(&runtime, &writer, &seed, false),
            stage(&runtime, &writer, &seed, false)
        );
        let (a, b) = (a?, b?);
        assert_ne!(a.0, b.0);
        assert_eq!(a.1, b.1);
        assert_eq!(a.2, b.2);
        assert_eq!(a.2.is_some(), enhanced);
        let external = prepare(
            event(tenant()?, source, "generic-origin", vec![3])?,
            seed.recorded_at(),
        )?;
        assert!(committed(store.append(&external, control).await)?.inserted());
        assert!(lookup(&runtime, &writer, &external).await?.is_none());
        assert!(stage(&runtime, &writer, &external, false).await.is_err());
        let changed = prepare(
            event(tenant()?, source, "accepted", vec![2])?,
            seed.recorded_at(),
        )?;
        assert!(lookup(&runtime, &writer, &changed).await?.is_none());
        assert!(stage(&runtime, &writer, &changed, false).await.is_err());
        for (from, to) in [
            (b"updated".as_slice(), b"another".as_slice()),
            (b"fixture.operation", b"fixture.different"),
            (b"abcdef01", b"abcdff01"),
        ] {
            let mut bytes = seed.canonical_bytes().to_vec();
            let at = bytes
                .windows(from.len())
                .position(|w| w == from)
                .context("fixture field")?;
            bytes[at..at + from.len()].copy_from_slice(to);
            let denied = PreparedAuditV1::from_canonical_bytes(bytes)?;
            assert!(stage(&runtime, &writer, &denied, false).await.is_err());
        }
        let foreign = prepare(
            event(tenant()?, "other", "other", vec![])?,
            seed.recorded_at(),
        )?;
        assert!(stage(&runtime, &writer, &foreign, false).await.is_err());
        let rolled = prepare(
            event(tenant()?, source, "rollback", vec![])?,
            seed.recorded_at(),
        )?;
        assert!(stage(&runtime, &writer, &rolled, true).await.is_err());
        assert!(lookup(&runtime, &writer, &rolled).await?.is_none());
        let business_id = format!("{source}:rollback");
        let changes = |id: String| async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM public.business_changes WHERE id=$1")
                .bind(id)
                .fetch_one(admin)
                .await
        };
        assert_eq!(changes(business_id.clone()).await?, 0);
        let ledger_id = format!("v1:{source}:rollback");
        let links = |id: String| async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM rss_ledger.entries WHERE record_id=$1",
            )
            .bind(id)
            .fetch_one(admin)
            .await
        };
        assert_eq!(links(ledger_id.clone()).await?, 0);
        assert!(stage(&runtime, &writer, &rolled, false).await?.0);
        assert_eq!(changes(business_id).await?, 1);
        assert_eq!(links(ledger_id).await?, i64::from(enhanced));
        assert_eq!(lookup(&runtime, &writer, &seed).await?, Some(a.1));
        runtime.close().await;
    }
    Ok(())
}

async fn lookup(
    rt: &PgRuntime,
    w: &ScopedWriter,
    r: &PreparedAuditV1,
) -> anyhow::Result<Option<u64>> {
    let (w, r) = (w.clone(), r.clone());
    Ok(rt
        .local_tx(execution()?, deadline()?, move |tx| {
            Box::pin(async move { Ok(w.receipt_in(tx, &r).await?.map(|row| row.position())) })
        })
        .await
        .fold(Ok, Err, Err, Err, Err, Err)?)
}
async fn stage(
    rt: &PgRuntime,
    w: &ScopedWriter,
    r: &PreparedAuditV1,
    rollback: bool,
) -> anyhow::Result<(bool, u64, Option<u64>)> {
    let (w, r) = (w.clone(), r.clone());
    Ok(rt
        .local_tx(execution()?, deadline()?, move |tx| {
            Box::pin(async move {
                w.lock_in(tx).await?;
                let staged = w.append_in(tx, &r).await?;
                if staged.inserted() {
                    let business_id = format!(
                        "{}:{}",
                        r.identity().source().source_id().as_str(),
                        r.identity().event_id().as_str()
                    );
                    tx.with_connection(move |c| {
                        Box::pin(async move {
                            sqlx::query("INSERT INTO public.business_changes(id) VALUES($1)")
                                .bind(business_id)
                                .execute(c)
                                .await?;
                            Ok(())
                        })
                    })
                    .await?;
                }
                if rollback {
                    return Err(PgError::from(Error::Conflict));
                }
                Ok((
                    staged.inserted(),
                    staged.record().position(),
                    staged.record().ledger_sequence(),
                ))
            })
        })
        .await
        .fold(Ok, Err, Err, Err, Err, Err)?)
}

#[expect(
    clippy::cognitive_complexity,
    reason = "Check the denied SQL operations on one physical login and verify its mode-specific denial."
)]
async fn raw_boundary(
    fixture: &testkit::PgTlsFixture,
    role: &str,
    id: &str,
    r: &PreparedAuditV1,
    enhanced: bool,
) -> anyhow::Result<()> {
    let p = fixture.params();
    let opts = PgConnectOptions::new()
        .host(&p.host)
        .port(p.port)
        .database(&p.database)
        .username(role)
        .password("fixture-password")
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert_from_pem(fixture.ca_pem().as_bytes().to_vec());
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?;
    for query in [
        "SELECT canonical FROM rss_audit.records",
        "SELECT tag FROM rss_ledger.heads",
        "SELECT payload FROM rss_ledger.entries",
        "SELECT write_key FROM rss_audit_writer.grants",
        "SELECT rss_audit.append_batch(NULL,NULL,NULL,NULL,NULL,NULL)",
        "SELECT rss_ledger.prepare_append(NULL,NULL,NULL,NULL)",
    ] {
        let err = sqlx::query(query)
            .execute(&pool)
            .await
            .err()
            .context("expected scoped SQL rejection")?;
        assert_eq!(
            err.as_database_error().and_then(|d| d.code()).as_deref(),
            Some("42501")
        );
    }
    let mut tx = pool.begin().await?;
    let tenant = tenant()?.to_string();
    sqlx::query("SELECT set_config('rss.tenant_id',$1,true)")
        .bind(&tenant)
        .execute(&mut *tx)
        .await?;
    if enhanced {
        let h = sqlx::query("SELECT * FROM rss_audit_writer.ledger_head($1::uuid,$2::uuid)")
            .bind(&tenant)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(h.len(), 4);
        assert!(h.try_get::<Option<i64>, _>("seq")?.is_some());
        assert_eq!(h.try_get::<Vec<u8>, _>("digest")?.len(), 32);
        let sql = "SELECT rss_audit_writer.ledger_append($1::uuid,$2::uuid,$3,$4,$4,$4)";
        let denied = sqlx::query(sql)
            .bind(&tenant)
            .bind(id)
            .bind(r.canonical_bytes())
            .bind(&[0_u8; 32][..])
            .execute(&mut *tx)
            .await
            .err()
            .context("expected scoped SQL rejection")?;
        assert_eq!(
            denied.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("PA001")
        );
    } else {
        let denied =
            sqlx::query("SELECT * FROM rss_audit_writer.plain_append($1::uuid,$2::uuid,$3)")
                .bind(&tenant)
                .bind(LEDGER_ID)
                .bind(r.canonical_bytes())
                .execute(&mut *tx)
                .await
                .err()
                .context("expected scoped SQL rejection")?;
        assert_eq!(
            denied.as_database_error().and_then(|e| e.code()).as_deref(),
            Some("PA001")
        );
    }
    tx.rollback().await?;
    pool.close().await;
    Ok(())
}

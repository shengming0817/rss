use super::*;

pub(super) enum PublicationFailure {
    StaleEpoch,
    Infrastructure,
}

pub(super) struct EffectWithPublication {
    pub(super) dr: bool,
    pub(super) fail: Arc<tokio::sync::Mutex<Option<PublicationFailure>>>,
}
impl PgConsumerEffect<Vec<u8>> for EffectWithPublication {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &MessageEnvelope<Vec<u8>>,
        _: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        let id = message.id().as_str().to_owned();
        tx.with_connection(move |c| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.effect_a VALUES ($1)")
                    .bind(id)
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await
        .map_err(PgConsumerEffectFailure::infrastructure)?;
        Ok(TerminalDisposition::Succeeded)
    }

    async fn after_local_publish(
        &self,
        tx: &mut PgTransaction<'_>,
        message: &MessageEnvelope<Vec<u8>>,
    ) -> Result<(), PgError> {
        let id = message.id().as_str().to_owned();
        let dr = self.dr;
        tx.with_connection(move |c| {
            Box::pin(async move {
                // The dependent update requires both staged terminal facts on this connection.
                let visible: String = sqlx::query_scalar(
                    "SELECT o.message_id FROM rss_transactional_messaging.outbox o
                JOIN rss_transactional_messaging.inbox i USING(tenant_id,message_id)
                LEFT JOIN LATERAL rss_transactional_messaging.local_projection_dr_status(o.tenant_id,o.seq,NULL) d ON true
                WHERE o.message_id=$1 AND i.disposition='succeeded' AND o.fingerprint=i.fingerprint
                AND CASE WHEN $2 THEN d.status='completed' AND d.projected_group=i.consumer_group AND d.fingerprint=i.fingerprint
                    ELSE o.status='published' AND o.projected_group=i.consumer_group END",
                )
                .bind(id).bind(dr)
                .fetch_one(&mut *c)
                .await?;
                sqlx::query("INSERT INTO public.effect_b VALUES($1) ON CONFLICT DO NOTHING")
                    .bind(if dr { format!("dr:{visible}") } else { visible })
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await?;
        let failure = self.fail.lock().await.take();
        match failure {
            Some(PublicationFailure::StaleEpoch) => {
                tx.with_tenant_connection(execution(tenant(), 2), |_| Box::pin(async { Ok(()) }))
                    .await
            }
            Some(PublicationFailure::Infrastructure) => {
                Err(sqlx::Error::Protocol("dependent update failed".into()).into())
            }
            None => Ok(()),
        }
    }
}

const ID: &str = "dependent-update";
type Projection = PgLocalProjection<EffectWithPublication, Key>;

async fn poll(p: &Projection) -> Result<PgProjectionOutcome, PgError> {
    only(
        collect_batch(p.project_batch(
            crate::execution(tenant(), 1),
            &Validator,
            NonZeroUsize::MIN,
            deadline(),
            Duration::from_secs(5),
        ))
        .await?,
    )
}

async fn check_rollbacks(
    f: &Fixture,
    p: &Projection,
    fail: &tokio::sync::Mutex<Option<PublicationFailure>>,
    existing: bool,
) -> anyhow::Result<()> {
    let first_effect = i64::from(existing);
    let inbox = existing.then(|| String::from("succeeded"));
    *fail.lock().await = Some(PublicationFailure::StaleEpoch);
    assert_eq!(attempt_status(poll(p).await?)?, Status::Fenced);
    assert_eq!(
        f.state(ID).await?,
        (first_effect, 0, inbox.clone(), "publishing".into())
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp() WHERE message_id=$1")
        .bind(ID).execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.inbox SET lease_until=clock_timestamp() WHERE message_id=$1 AND disposition IS NULL")
        .bind(ID).execute(&f.owner).await?;

    *fail.lock().await = Some(PublicationFailure::Infrastructure);
    assert_eq!(
        attempt_status(poll(p).await?)?,
        Status::InfrastructureTransient
    );
    assert_eq!(
        f.state(ID).await?,
        (first_effect, 0, inbox, "pending".into())
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp() WHERE message_id=$1")
        .bind(ID).execute(&f.owner).await?;
    Ok(())
}

async fn unknown_commit(f: &Fixture, p: &Projection) -> anyhow::Result<()> {
    p.inject_next_projection_fault(
        PgTransactionFault::CommitUnknownAfterAck,
        std::future::ready(()),
    )?;
    let recovery = uncertain_projection(poll(p).await?)?;
    assert_eq!(
        p.resolve(&recovery, deadline())
            .await?
            .map(|r| r.disposition()),
        Some(TerminalDisposition::Succeeded)
    );
    assert_eq!(
        f.state(ID).await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    Ok(())
}

pub(super) async fn run(f: &Fixture) -> anyhow::Result<()> {
    f.append(ID, "dependent").await?;
    let fail = Arc::default();
    let p = Fixture::projection_for(
        f.worker.clone(),
        EffectWithPublication {
            fail: Arc::clone(&fail),
            dr: false,
        },
        MessagingDomain::parse("dependent")?,
        group()?,
    )
    .await?;
    check_rollbacks(f, &p, &fail, false).await?;
    unknown_commit(f, &p).await?;

    // An existing successful Inbox may predate local source settlement.
    sqlx::query("DELETE FROM public.effect_b WHERE id=$1")
        .bind(ID)
        .execute(&f.owner)
        .await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='pending',retry_after=clock_timestamp() WHERE message_id=$1")
        .bind(ID).execute(&f.owner).await?;
    check_rollbacks(f, &p, &fail, true).await?;
    assert_eq!(
        committed_projection(poll(&p).await?)?.disposition(),
        TerminalDisposition::Succeeded
    );
    assert_eq!(
        f.state(ID).await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    Ok(())
}

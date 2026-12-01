use super::*;

pub(super) struct EffectWithPublication {
    pub(super) dr: bool,
    pub(super) fail: Arc<std::sync::Mutex<Option<PgError>>>,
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
        if let Some(error) = self.fail.lock().unwrap().take() {
            return Err(error);
        }
        Ok(())
    }
}

pub(super) async fn run(f: &Fixture) -> anyhow::Result<()> {
    let id = "dependent-update";
    f.append(id, "dependent").await?;
    let fenced = || {
        rss_transactional_messaging::error::MessagingError::new(
            rss_transactional_messaging::error::MessagingErrorKind::OwnershipLost,
            std::io::Error::other("dependent owner fenced"),
        )
        .into()
    };
    let transient = || sqlx::Error::Protocol("dependent update failed".into()).into();
    let fail = Arc::new(std::sync::Mutex::new(Some(fenced())));
    let p = Fixture::projection_for(
        f.worker.clone(),
        EffectWithPublication {
            fail: fail.clone(),
            dr: false,
        },
        MessagingDomain::parse("dependent")?,
        group()?,
    )
    .await?;
    let poll = async || {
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
    };
    assert_eq!(attempt_status(poll().await?)?, Status::Fenced);
    assert_eq!(f.state(id).await?, (0, 0, None, "publishing".into()));
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp() WHERE message_id=$1").bind(id).execute(&f.owner).await?;
    sqlx::query("UPDATE rss_transactional_messaging.inbox SET lease_until=clock_timestamp() WHERE message_id=$1").bind(id).execute(&f.owner).await?;
    *fail.lock().unwrap() = Some(transient());
    assert_eq!(
        attempt_status(poll().await?)?,
        Status::InfrastructureTransient
    );
    assert_eq!(f.state(id).await?, (0, 0, None, "pending".into()));
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp() WHERE message_id=$1")
        .bind(id).execute(&f.owner).await?;
    p.inject_next_projection_fault(
        PgTransactionFault::CommitUnknownAfterAck,
        std::future::ready(()),
    )?;
    let recovery = uncertain_projection(poll().await?)?;
    assert_eq!(
        p.resolve(&recovery, deadline())
            .await?
            .map(|r| r.disposition()),
        Some(TerminalDisposition::Succeeded)
    );
    assert_eq!(
        f.state(id).await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    // A prior Inbox success can predate local publication. Recreate that state and
    // require the publication step to run without repeating the original effect.
    sqlx::query("DELETE FROM public.effect_b WHERE id=$1")
        .bind(id)
        .execute(&f.owner)
        .await?;
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET status='pending',retry_after=clock_timestamp() WHERE message_id=$1")
        .bind(id).execute(&f.owner).await?;
    *fail.lock().unwrap() = Some(fenced());
    assert_eq!(attempt_status(poll().await?)?, Status::Fenced);
    assert_eq!(
        f.state(id).await?,
        (1, 0, Some("succeeded".into()), "publishing".into())
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET lease_until=clock_timestamp() WHERE message_id=$1").bind(id).execute(&f.owner).await?;
    *fail.lock().unwrap() = Some(transient());
    assert_eq!(
        attempt_status(poll().await?)?,
        Status::InfrastructureTransient
    );
    assert_eq!(
        f.state(id).await?,
        (1, 0, Some("succeeded".into()), "pending".into())
    );
    sqlx::query("UPDATE rss_transactional_messaging.outbox SET retry_after=clock_timestamp() WHERE message_id=$1")
        .bind(id).execute(&f.owner).await?;
    assert_eq!(
        committed_projection(poll().await?)?.disposition(),
        TerminalDisposition::Succeeded
    );
    assert_eq!(
        f.state(id).await?,
        (1, 1, Some("succeeded".into()), "published".into())
    );
    Ok(())
}

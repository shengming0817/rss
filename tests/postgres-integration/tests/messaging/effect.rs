use crate::db::Db;
use anyhow::Result;
use rss_transactional_messaging::{
    fence::ExecutionBinding, message::MessageEnvelope, policy::OperationDeadline, transaction::*,
};
use rss_transactional_messaging_postgres::{
    PgConsumerEffect, PgConsumerEffectFailure, PgTransaction,
};

pub struct Bound(pub ExecutionBinding);
impl IngressValidator<Vec<u8>> for Bound {
    fn validate(
        &self,
        input: IngressChallenge<'_, Vec<u8>>,
    ) -> Result<VerifiedIngress, EnvelopeValidationFailure> {
        Ok(input.verified(self.0))
    }
}

pub struct Write(pub TerminalDisposition);
impl PgConsumerEffect<Vec<u8>> for Write {
    async fn apply(
        &self,
        tx: &mut PgTransaction<'_>,
        m: &MessageEnvelope<Vec<u8>>,
        _: OperationDeadline,
    ) -> Result<TerminalDisposition, PgConsumerEffectFailure> {
        let mut id = m.id().as_str();
        tx.with_connection_context(&mut id, |id, c| {
            Box::pin(async move {
                sqlx::query("INSERT INTO public.effects(id) VALUES($1)")
                    .bind(*id)
                    .execute(c)
                    .await?;
                Ok(())
            })
        })
        .await
        .map_err(PgConsumerEffectFailure::infrastructure)?;
        Ok(self.0)
    }
}

pub async fn table(db: &Db) -> Result<()> {
    sqlx::raw_sql("CREATE TABLE public.effects(id text PRIMARY KEY); GRANT INSERT ON public.effects TO r5_consumer").execute(&db.owner).await?;
    Ok(())
}

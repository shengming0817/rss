use rss_saga::*;
use saga_test_support as support;
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
use support::*;
use tokio_util::sync::CancellationToken;

struct StoredInstance {
    snapshot: Snapshot,
    lease: Lease,
    active: bool,
}
#[derive(Default, Clone)]
struct Memory(
    Arc<Mutex<HashMap<Scope, StoredInstance>>>,
    Arc<std::sync::atomic::AtomicBool>,
    Arc<std::sync::atomic::AtomicU8>,
    Arc<std::sync::atomic::AtomicUsize>,
    Arc<RenewalFault>,
);
#[derive(Default)]
struct RenewalFault {
    point: std::sync::atomic::AtomicU8,
    entered: tokio::sync::Notify,
    fenced: std::sync::atomic::AtomicBool,
}
impl Store for Memory {
    async fn register<T: Timer>(
        &self,
        scope: Scope,
        d: &Definition,
        capacity: HistoryCapacity,
        _: &Control<'_, T>,
    ) -> Result<(), Error> {
        let mut data = self
            .0
            .lock()
            .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?;
        if let Some(instance) = data.get(&scope) {
            let snapshot = &instance.snapshot;
            if snapshot.definition() != d || snapshot.head().capacity() != capacity {
                return Err(Error::new(rss_saga::ErrorKind::Conflict));
            }
        } else {
            data.insert(
                scope,
                StoredInstance {
                    snapshot: Snapshot::empty(d.clone(), capacity, read_budget()?)?,
                    lease: Lease::from_provider(scope, uuid::Uuid::new_v4(), 1)?,
                    active: false,
                },
            );
        }
        Ok(())
    }
    async fn claim<T: Timer>(
        &self,
        scope: Scope,
        _: Duration,
        _: &Control<'_, T>,
    ) -> Result<Lease, Error> {
        let mut data = self
            .0
            .lock()
            .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?;
        let instance = data
            .get_mut(&scope)
            .ok_or(Error::new(rss_saga::ErrorKind::Store))?;
        // Deterministic test-only takeover substitutes for explicitly expired database leases.
        instance.lease =
            Lease::from_provider(scope, uuid::Uuid::new_v4(), instance.lease.epoch() + 1)?;
        instance.active = true;
        Ok(instance.lease.clone())
    }
    async fn renew<T: Timer>(
        &self,
        _: &Lease,
        _: Duration,
        _: &Control<'_, T>,
    ) -> Result<(), Error> {
        if self.4.point.load(Ordering::SeqCst) != 0 {
            self.4.entered.notified().await;
            return Err(Error::provider(
                if self.4.fenced.load(Ordering::SeqCst) {
                    ErrorKind::Fenced
                } else {
                    ErrorKind::Store
                },
                DiagnosticPhase::Operation,
                Some("08006"),
                std::io::Error::other("renewal fixture"),
            ));
        }
        Ok(())
    }
    async fn release<T: Timer>(&self, lease: &Lease, _: &Control<'_, T>) -> Result<(), Error> {
        if self.2.load(Ordering::SeqCst) == 3 {
            return Err(ErrorKind::Store.into());
        }
        let mut data = self.0.lock().map_err(|_| ErrorKind::Store)?;
        let instance = data.get_mut(&lease.scope()).ok_or(ErrorKind::Store)?;
        if instance.lease.token() != lease.token() {
            return Err(ErrorKind::Fenced.into());
        }
        instance.active = false;
        self.3.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn history_head<T: Timer>(
        &self,
        lease: &Lease,
        _: &Control<'_, T>,
    ) -> Result<HistoryHead, Error> {
        let data = self.0.lock().map_err(|_| Error::new(ErrorKind::Store))?;
        let instance = data.get(&lease.scope()).ok_or(ErrorKind::Store)?;
        if instance.lease.token() != lease.token() {
            return Err(ErrorKind::Fenced.into());
        }
        Ok(instance.snapshot.head().clone())
    }
    async fn extend_history<T: Timer>(
        &self,
        lease: &Lease,
        expected_revision: u64,
        expected: HistoryCapacity,
        capacity: HistoryCapacity,
        _: &Control<'_, T>,
    ) -> Result<(), Error> {
        let mut data = self.0.lock().map_err(|_| Error::new(ErrorKind::Store))?;
        let instance = data.get_mut(&lease.scope()).ok_or(ErrorKind::Store)?;
        if instance.lease.token() != lease.token() {
            return Err(ErrorKind::Fenced.into());
        }
        if instance.snapshot.revision() != expected_revision {
            return Err(ErrorKind::Conflict.into());
        }
        instance.snapshot.extend_capacity(expected, capacity)
    }
    async fn snapshot<T: Timer>(
        &self,
        l: &Lease,
        read: ReadBudget,
        _: &Control<'_, T>,
    ) -> Result<Snapshot, Error> {
        if self.4.point.load(Ordering::SeqCst) == 3 {
            self.4.entered.notify_one();
            std::future::pending::<()>().await;
        }
        if self.2.load(Ordering::SeqCst) == 2 {
            return Err(Error::new(ErrorKind::Store));
        }
        self.0
            .lock()
            .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?
            .get(&l.scope())
            .map(|instance| instance.snapshot.clone())
            .ok_or(Error::new(rss_saga::ErrorKind::Store))?
            .with_read_budget(read)
    }
    async fn commit<T: Timer>(
        &self,
        l: &Lease,
        m: &Mutation,
        _: &Control<'_, T>,
    ) -> Result<(), Error> {
        if self.2.load(Ordering::SeqCst) == 1 {
            std::future::pending::<()>().await;
        }
        let applied = m.event().kind == EventKind::ForwardApplied;
        if applied && m.event().step == 1 && self.2.load(Ordering::SeqCst) == 5 {
            std::future::pending::<()>().await;
        }
        if applied && self.4.point.load(Ordering::SeqCst) == 1 {
            self.4.entered.notify_one();
            std::future::pending::<()>().await;
        }
        {
            let mut data = self
                .0
                .lock()
                .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?;
            let instance = data
                .get_mut(&l.scope())
                .ok_or(Error::new(rss_saga::ErrorKind::Store))?;
            if instance.lease.token() != l.token() {
                return Err(Error::new(rss_saga::ErrorKind::Fenced));
            }
            instance.snapshot.apply(m.event().clone())?;
            if applied && m.event().step == 1 && self.2.load(Ordering::SeqCst) == 4 {
                return Err(ErrorKind::CommitUnknown.into());
            }
            if m.event().kind == EventKind::ForwardIntent && self.1.swap(false, Ordering::SeqCst) {
                return Err(Error::new(ErrorKind::CommitUnknown));
            }
        }
        if applied && self.4.point.load(Ordering::SeqCst) == 2 {
            self.4.entered.notify_one();
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    async fn candidates<T: Timer>(
        &self,
        filter: CandidateFilter,
        t: rss_request_context::TenantId,
        after: Option<uuid::Uuid>,
        n: u32,
        _: &Control<'_, T>,
    ) -> Result<Vec<Scope>, Error> {
        let data = self.0.lock().map_err(|_| ErrorKind::Store)?;
        let mut scopes = Vec::new();
        for (scope, instance) in data.iter() {
            if !instance.active
                && scope.tenant() == t
                && after.is_none_or(|id| scope.id() > id)
                && instance.snapshot.candidate_filter()? == Some(filter)
            {
                scopes.push(*scope);
            }
        }
        scopes.sort_by_key(|s| s.id());
        scopes.truncate(n as usize);
        Ok(scopes)
    }
}
fn scope() -> anyhow::Result<Scope> {
    Ok(Scope::new(
        rss_request_context::TenantId::parse("11111111-2222-4333-8444-555555555555")?,
        uuid::Uuid::new_v4(),
    ))
}
#[tokio::test]
async fn effect_unknown_recovers_by_probe_without_reexecuting() -> anyhow::Result<()> {
    let d = definition(&["one", "two"])?;
    let effects = Arc::new(Effects::default());
    effects.unknown_once.store(true, Ordering::SeqCst);
    let memory = Memory::default();
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    let e = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), effects.clone(), false)?,
        read_budget()?,
    );
    e.register(s, &d, history_capacity()?, &control).await?;
    assert!(matches!(
        e.run(s, 10, &control).await,
        Err(ref failure) if failure.kind()==rss_saga::ErrorKind::EffectUnknown
    ));
    drop(e);
    let recovered = Executor::new(
        memory,
        protection()?,
        registry(d, effects.clone(), false)?,
        read_budget()?,
    );
    assert_eq!(
        recovered.run(s, 10, &control).await?.head().status(),
        Status::Succeeded
    );
    assert_eq!(
        *effects
            .calls
            .lock()
            .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?,
        vec!["execute:one", "probe:one", "execute:two"]
    );
    Ok(())
}
#[tokio::test]
async fn failed_compensation_resumes_once_in_reverse_order() -> anyhow::Result<()> {
    let d = definition(&["one", "two", "three"])?;
    let effects = Arc::new(Effects::default());
    effects.fail_undo.store(true, Ordering::SeqCst);
    let memory = Memory::default();
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    let e = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), effects.clone(), true)?,
        read_budget()?,
    );
    e.register(s, &d, history_capacity()?, &control).await?;
    let paused = e.run(s, 20, &control).await?;
    assert_eq!(paused.head().status(), Status::CompensationFailed);
    assert!(matches!(
        e.resume(s, paused.head().revision() - 1, 20, &control).await,
        Err(ref failure) if failure.kind()==rss_saga::ErrorKind::Conflict
    ));
    drop(e);
    let recovered = Executor::new(
        memory.clone(),
        protection()?,
        registry(d, effects.clone(), true)?,
        read_budget()?,
    );
    assert_eq!(
        recovered
            .resume(s, paused.head().revision(), 20, &control)
            .await?
            .head()
            .status(),
        Status::Compensated
    );
    assert_eq!(
        *effects
            .undo
            .lock()
            .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?,
        vec!["two", "one"]
    );
    let data = memory
        .0
        .lock()
        .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?;
    let events = data
        .get(&s)
        .ok_or(Error::new(rss_saga::ErrorKind::Store))?
        .snapshot
        .events();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.step == 1 && e.kind == EventKind::CompensationIntent)
            .map(|e| e.attempt)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    Ok(())
}
#[tokio::test]
async fn changed_definition_and_cancel_never_admit_effects() -> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let memory = Memory::default();
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    let effects = Arc::new(Effects::default());
    let e = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), effects.clone(), false)?,
        read_budget()?,
    );
    e.register(s, &d, history_capacity()?, &control).await?;
    let wrong = Executor::new(
        memory,
        protection()?,
        registry(definition(&["one", "two"])?, effects.clone(), false)?,
        read_budget()?,
    );
    assert!(matches!(
        wrong.run(s, 10, &control).await,
        Err(ref failure) if failure.kind()==rss_saga::ErrorKind::UnsupportedDefinition
    ));
    cancel.cancel();
    assert!(matches!(
        e.run(s, 10, &control).await,
        Err(ref failure) if failure.kind()==rss_saga::ErrorKind::Cancelled
    ));
    assert!(
        effects
            .calls
            .lock()
            .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?
            .is_empty()
    );
    Ok(())
}
#[tokio::test]
async fn unknown_compensation_is_probed_after_restart() -> anyhow::Result<()> {
    let d = definition(&["one", "two", "three"])?;
    let effects = Arc::new(Effects::default());
    effects.unknown_undo_once.store(true, Ordering::SeqCst);
    let memory = Memory::default();
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    let e = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), effects.clone(), true)?,
        read_budget()?,
    );
    e.register(s, &d, history_capacity()?, &control).await?;
    assert!(matches!(
        e.run(s, 20, &control).await,
        Err(ref failure) if failure.kind()==rss_saga::ErrorKind::EffectUnknown
    ));
    drop(e);
    let e = Executor::new(
        memory.clone(),
        protection()?,
        registry(d, effects.clone(), true)?,
        read_budget()?,
    );
    assert_eq!(
        e.run(s, 20, &control).await?.head().status(),
        Status::Compensated
    );
    let data = memory
        .0
        .lock()
        .map_err(|_| Error::new(rss_saga::ErrorKind::Store))?;
    let events = data
        .get(&s)
        .ok_or(Error::new(rss_saga::ErrorKind::Store))?
        .snapshot
        .events();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.step == 1 && e.kind == EventKind::CompensationIntent)
            .count(),
        1
    );
    Ok(())
}
#[tokio::test]
async fn negative_probe_after_intent_crash_does_not_exhaust_one_attempt() -> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let effects = Arc::new(Effects::default());
    let memory = Memory::default();
    memory.1.store(true, Ordering::SeqCst);
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    let e = Executor::new(
        memory.clone(),
        protection()?,
        registry(d, effects.clone(), false)?,
        read_budget()?,
    );
    let d = definition(&["one"])?;
    e.register(s, &d, history_capacity()?, &control).await?;
    assert!(
        matches!(e.run(s,10,&control).await,Err(error) if error.kind()==ErrorKind::CommitUnknown)
    );
    assert_eq!(
        e.run(s, 10, &control).await?.head().status(),
        Status::Succeeded
    );
    assert_eq!(
        *effects
            .calls
            .lock()
            .map_err(|_| Error::new(ErrorKind::Store))?,
        vec!["probe:one", "execute:one"]
    );
    let data = memory.0.lock().map_err(|_| Error::new(ErrorKind::Store))?;
    let events = data
        .get(&s)
        .ok_or(Error::new(ErrorKind::Store))?
        .snapshot
        .events();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == EventKind::ForwardIntent)
            .map(|e| e.attempt)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert!(
        events
            .iter()
            .any(|e| e.kind == EventKind::ForwardProbeNotApplied)
    );
    Ok(())
}
#[tokio::test]
async fn successful_receipt_is_typed_and_bound_to_the_final_action() -> anyhow::Result<()> {
    let d = definition(&["one", "two"])?;
    let effects = Arc::new(Effects::default());
    let (builder, completion) = DefinitionBuilder::new(d.clone())?
        .step(Action {
            name: "one",
            fail: false,
            effects: effects.clone(),
        })?
        .last_step(Action {
            name: "two",
            fail: false,
            effects,
        })?;
    let e = Executor::new(
        Memory::default(),
        protection()?,
        Registry::builder().register(builder)?.finish(),
        read_budget()?,
    );
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    let s = scope()?;
    e.register(s, &d, history_capacity()?, &control).await?;
    let report = e.run(s, 10, &control).await?;
    let reference = report
        .success
        .ok_or(Error::new(ErrorKind::ReceiptUnavailable))?;
    assert_eq!(reference.scope(), s);
    assert_eq!(
        e.success_receipt(&reference, &completion, &control).await?,
        "two"
    );
    Ok(())
}
struct SelectiveStep;
impl Step for SelectiveStep {
    type Receipt = String;
    fn name(&self) -> &str {
        "one"
    }
    fn receipt_schema(&self) -> &str {
        "receipt.v1"
    }
    async fn execute(&self, c: EffectContext) -> EffectOutcome<String> {
        if c.scope().id() == uuid::Uuid::from_u128(1) {
            EffectOutcome::Unknown
        } else {
            EffectOutcome::Applied("one".into())
        }
    }
    async fn probe(&self, _: EffectContext) -> ProbeOutcome<String> {
        ProbeOutcome::Unknown
    }
    async fn compensate(&self, _: EffectContext, _: String) -> EffectOutcome<()> {
        EffectOutcome::Unknown
    }
    async fn probe_compensation(&self, _: EffectContext, _: String) -> ProbeOutcome<()> {
        ProbeOutcome::Unknown
    }
}
#[tokio::test]
async fn sweep_cursor_and_total_budget_prevent_unknown_instance_starvation() -> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let registry = Registry::builder()
        .register(DefinitionBuilder::new(d.clone())?.step(SelectiveStep)?)?
        .finish();
    let e = Executor::new(Memory::default(), protection()?, registry, read_budget()?);
    let tenant = scope()?.tenant();
    let a = Scope::new(tenant, uuid::Uuid::from_u128(1));
    let b = Scope::new(tenant, uuid::Uuid::from_u128(2));
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    e.register(a, &d, history_capacity()?, &control).await?;
    e.register(b, &d, history_capacity()?, &control).await?;
    let first = e
        .run_once(tenant, None, SweepBudget::new(2, 1)?, &control)
        .await?;
    assert_eq!(first.items.len(), 1);
    assert!(
        matches!(&first.items[0].result,Err(failure) if failure.error.kind()==ErrorKind::EffectUnknown)
    );
    let second = e
        .run_once(tenant, first.next_cursor, SweepBudget::new(2, 1)?, &control)
        .await?;
    assert_eq!(second.items[0].scope, b);
    assert_eq!(
        second.items[0]
            .result
            .as_ref()
            .map_err(Clone::clone)?
            .head()
            .status(),
        Status::Succeeded
    );
    Ok(())
}
#[tokio::test]
async fn sweep_failure_distinguishes_verified_head_from_completed_advances() -> anyhow::Result<()> {
    let d = definition(&["one", "two"])?;
    for (fault, kind, revision, advances, stop) in [
        (2, ErrorKind::Store, None, 0, SweepStop::PageComplete),
        (3, ErrorKind::Store, Some(4), 2, SweepStop::PageComplete),
        (
            4,
            ErrorKind::CommitUnknown,
            Some(3),
            1,
            SweepStop::PageComplete,
        ),
        (5, ErrorKind::CommitUnknown, Some(3), 1, SweepStop::Deadline),
    ] {
        let memory = Memory::default();
        let effects = Arc::new(Effects::default());
        let executor = Executor::new(
            memory.clone(),
            protection()?,
            registry(d.clone(), effects.clone(), false)?,
            read_budget()?,
        );
        let s = scope()?;
        let clock = Clock::new();
        let cancel = CancellationToken::new();
        let c = Control::new(&clock, Duration::from_secs(1), &cancel);
        executor.register(s, &d, history_capacity()?, &c).await?;
        memory.2.store(fault, Ordering::SeqCst);
        let page = executor
            .run_once(s.tenant(), None, SweepBudget::new(2, 4)?, &c)
            .await?;
        assert_eq!(page.next_cursor, Some(s));
        assert_eq!(page.stop, stop);
        let failure = page.items[0]
            .result
            .as_ref()
            .err()
            .ok_or_else(|| anyhow::anyhow!("expected instance failure"))?;
        assert_eq!(failure.error.kind(), kind);
        assert_eq!(failure.advances, advances);
        assert_eq!(failure.head().map(HistoryHead::revision), revision);

        memory.2.store(0, Ordering::SeqCst);
        let fresh = Control::new(&clock, Duration::from_secs(10), &cancel);
        assert_eq!(
            executor.run(s, 4, &fresh).await?.head().status(),
            Status::Succeeded
        );
        let calls = effects.calls.lock().map_err(|_| ErrorKind::Store)?;
        assert_eq!(calls.iter().filter(|x| *x == "execute:two").count(), 1);
        assert_eq!(
            calls.iter().filter(|x| *x == "probe:two").count(),
            usize::from(fault == 5)
        );
    }
    Ok(())
}
#[tokio::test]
async fn sweep_retains_both_effect_and_release_failures() -> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let memory = Memory::default();
    let effects = Arc::new(Effects::default());
    let executor = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), effects.clone(), false)?,
        read_budget()?,
    );
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let c = Control::new(&clock, Duration::from_secs(10), &cancel);
    executor.register(s, &d, history_capacity()?, &c).await?;
    memory.2.store(3, Ordering::SeqCst);
    effects.unknown_once.store(true, Ordering::SeqCst);
    let page = executor
        .run_once(s.tenant(), None, SweepBudget::new(1, 2)?, &c)
        .await?;
    let failure = page.items[0]
        .result
        .as_ref()
        .err()
        .ok_or_else(|| anyhow::anyhow!("expected double failure"))?;
    assert_eq!(failure.error.kind(), ErrorKind::EffectUnknown);
    assert_eq!(
        failure.release_error.as_ref().map(Error::kind),
        Some(ErrorKind::Store)
    );
    assert_eq!(failure.head().map(HistoryHead::revision), Some(1));
    assert_eq!(failure.advances, 0);
    effects.unknown_probe.store(true, Ordering::SeqCst);
    assert!(matches!(executor.run(s, 1, &c).await, Err(error) if error.kind() == ErrorKind::Store));
    Ok(())
}
#[cfg(feature = "rss-runtime")]
struct PendingStep(Arc<tokio::sync::Notify>);
#[cfg(feature = "rss-runtime")]
impl Step for PendingStep {
    type Receipt = String;
    fn name(&self) -> &str {
        "one"
    }
    fn receipt_schema(&self) -> &str {
        "receipt.v1"
    }
    async fn execute(&self, _: EffectContext) -> EffectOutcome<String> {
        self.0.notify_one();
        std::future::pending().await
    }
    async fn probe(&self, _: EffectContext) -> ProbeOutcome<String> {
        ProbeOutcome::Unknown
    }
    async fn compensate(&self, _: EffectContext, _: String) -> EffectOutcome<()> {
        EffectOutcome::Unknown
    }
    async fn probe_compensation(&self, _: EffectContext, _: String) -> ProbeOutcome<()> {
        ProbeOutcome::Unknown
    }
}
#[cfg(feature = "rss-runtime")]
#[tokio::test]
async fn managed_cancellation_is_a_clean_lifecycle_exit() -> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let entered = Arc::new(tokio::sync::Notify::new());
    let registry = Registry::builder()
        .register(DefinitionBuilder::new(d.clone())?.step(PendingStep(entered.clone()))?)?
        .finish();
    let e = Executor::new(Memory::default(), protection()?, registry, read_budget()?);
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    e.register(s, &d, history_capacity()?, &control).await?;
    let (start, status) = rss_runtime::ManagedTask::prepare("saga-test", Duration::from_secs(1));
    let (registration, result) =
        Arc::new(e).into_registration(start, Clock::new(), s, 10, Duration::from_secs(60));
    let mut stack = rss_runtime::ShutdownStack::try_new(
        rss_runtime::TotalDrainBudget::new(Duration::from_secs(2))?,
        std::sync::Arc::new(ShutdownTimer),
    )?;
    let mut startup = stack.startup()?;
    startup.stage_task_with_token(registration);
    startup.commit().finish();
    tokio::time::timeout(Duration::from_secs(1), entered.notified()).await?;
    assert!(stack.shutdown().join().await?.is_clean());
    assert_eq!(
        status.current(),
        rss_runtime::TaskState::Stopped(rss_runtime::TaskExit::Cancelled)
    );
    assert!(matches!(result.await?,Err(error) if error.kind()==ErrorKind::Cancelled));
    Ok(())
}

#[tokio::test]
async fn interrupted_commit_is_unknown() -> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let memory = Memory::default();
    let e = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), Arc::new(Effects::default()), false)?,
        read_budget()?,
    );
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_millis(50), &cancel);
    e.register(s, &d, history_capacity()?, &control).await?;
    memory.2.store(1, Ordering::SeqCst);
    assert!(
        matches!(e.run(s,10,&control).await,Err(error) if error.kind()==ErrorKind::CommitUnknown)
    );
    assert_eq!(memory.3.load(Ordering::SeqCst), 0);
    Ok(())
}
#[tokio::test]
async fn receipt_snapshot_failure_releases_claim() -> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let effects = Arc::new(Effects::default());
    let (builder, completion) = DefinitionBuilder::new(d.clone())?.last_step(Action {
        name: "one",
        effects,
        fail: false,
    })?;
    let memory = Memory::default();
    let e = Executor::new(
        memory.clone(),
        protection()?,
        Registry::builder().register(builder)?.finish(),
        read_budget()?,
    );
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    e.register(s, &d, history_capacity()?, &control).await?;
    let report = e.run(s, 10, &control).await?;
    let reference = report
        .success
        .ok_or_else(|| anyhow::anyhow!("missing result"))?;
    let releases = memory.3.load(Ordering::SeqCst);
    memory.2.store(2, Ordering::SeqCst);
    assert!(
        matches!(e.success_receipt(&reference,&completion,&control).await,Err(error) if error.kind()==ErrorKind::Store)
    );
    assert_eq!(memory.3.load(Ordering::SeqCst), releases + 1);
    Ok(())
}

#[cfg(feature = "rss-runtime")]
#[tokio::test]
async fn managed_yield_and_pause_preserve_continuation_owner() -> anyhow::Result<()> {
    let d = definition(&["one", "two", "three"])?;
    let effects = Arc::new(Effects::default());
    effects.fail_undo.store(true, Ordering::SeqCst);
    let e = Arc::new(Executor::new(
        Memory::default(),
        protection()?,
        registry(d.clone(), effects, true)?,
        read_budget()?,
    ));
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let control = Control::new(&clock, Duration::from_secs(10), &cancel);
    e.register(s, &d, history_capacity()?, &control).await?;
    for (budget, expected) in [(1, RunStop::Yielded), (30, RunStop::Paused)] {
        let (start, _) =
            rss_runtime::ManagedTask::prepare("saga-continuation", Duration::from_secs(1));
        let (registration, result) =
            e.clone()
                .into_registration(start, Clock::new(), s, budget, Duration::from_secs(10));
        let mut stack = rss_runtime::ShutdownStack::try_new(
            rss_runtime::TotalDrainBudget::new(Duration::from_secs(1))?,
            std::sync::Arc::new(ShutdownTimer),
        )?;
        let mut startup = stack.startup()?;
        startup.stage_task_with_token(registration);
        startup.commit().finish();
        let report = result.await??;
        assert_eq!(report.stop, expected);
        assert!(stack.shutdown().join().await?.is_clean());
        if expected == RunStop::Paused {
            assert_eq!(
                e.resume(s, report.head().revision(), 30, &control)
                    .await?
                    .head()
                    .status(),
                Status::Compensated
            );
        }
    }
    Ok(())
}

pub struct ShutdownTimer;
impl rss_request_context::Clock for ShutdownTimer {
    #[allow(clippy::disallowed_methods)] // reason: this concrete test clock owns the Tokio time domain.
    fn now(&self) -> std::time::Instant {
        tokio::time::Instant::now().into_std()
    }
}
impl rss_request_context::ExecutionTimer for ShutdownTimer {
    async fn sleep_until(&self, deadline: rss_request_context::Deadline) {
        tokio::task::unconstrained(tokio::time::sleep_until(deadline.instant().into())).await;
    }
}

#[tokio::test]
async fn renewal_interrupts_commit_without_losing_settlement() -> anyhow::Result<()> {
    for point in [1, 2, 3] {
        for fenced in [false, true] {
            let d = definition(&["one"])?;
            let memory = Memory::default();
            memory.4.point.store(point, Ordering::SeqCst);
            memory.4.fenced.store(fenced, Ordering::SeqCst);
            let effects = Arc::new(Effects::default());
            let e = Executor::new(
                memory.clone(),
                protection()?,
                registry(d.clone(), effects.clone(), false)?,
                read_budget()?,
            )
            .with_lease_policy(LeasePolicy::new(Duration::from_millis(30))?);
            let s = scope()?;
            let clock = Clock::new();
            let cancel = CancellationToken::new();
            let control = Control::new(&clock, Duration::from_secs(5), &cancel);
            e.register(s, &d, history_capacity()?, &control).await?;
            let error = e
                .run(s, 10, &control)
                .await
                .err()
                .ok_or_else(|| anyhow::anyhow!("missing renewal error"))?;
            let expected = if point != 3 {
                ErrorKind::CommitUnknown
            } else if fenced {
                ErrorKind::Fenced
            } else {
                ErrorKind::Store
            };
            assert_eq!(error.kind(), expected);
            let diagnostic = error
                .diagnostic()
                .ok_or_else(|| anyhow::anyhow!("lost diagnostic"))?;
            assert_eq!(diagnostic.phase(), DiagnosticPhase::Operation);
            assert_eq!(diagnostic.sqlstate(), Some("08006"));
            assert_eq!(
                memory.3.load(Ordering::SeqCst),
                usize::from(point == 3 && !fenced)
            );
            memory.4.point.store(0, Ordering::SeqCst);
            assert_eq!(
                e.run(s, 10, &control).await?.head().status(),
                Status::Succeeded
            );
            let calls = effects
                .calls
                .lock()
                .map_err(|_| anyhow::anyhow!("effects lock"))?;
            assert_eq!(
                calls.iter().filter(|call| *call == "execute:one").count(),
                1
            );
            assert_eq!(
                calls.iter().filter(|call| *call == "probe:one").count(),
                usize::from(point == 1)
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn caller_cancellation_preserves_pending_applied_commit() -> anyhow::Result<()> {
    for point in [1, 2] {
        let d = definition(&["one"])?;
        let memory = Memory::default();
        memory.4.point.store(point, Ordering::SeqCst);
        let effects = Arc::new(Effects::default());
        let executor = Executor::new(
            memory.clone(),
            protection()?,
            registry(d.clone(), effects.clone(), false)?,
            read_budget()?,
        );
        let s = scope()?;
        let clock = Clock::new();
        let cancel = CancellationToken::new();
        let control = Control::new(&clock, Duration::from_secs(5), &cancel);
        executor
            .register(s, &d, history_capacity()?, &control)
            .await?;
        let interrupt = async {
            memory.4.entered.notified().await;
            cancel.cancel();
        };
        let (result, ()) = tokio::join!(
            executor.run_once(s.tenant(), None, SweepBudget::new(1, 10)?, &control),
            interrupt
        );
        let sweep = result?;
        assert_eq!(sweep.stop, SweepStop::Cancelled);
        let failure = sweep.items[0]
            .result
            .as_ref()
            .err()
            .ok_or_else(|| anyhow::anyhow!("expected interrupted commit"))?;
        assert_eq!(failure.error.kind(), ErrorKind::CommitUnknown);
        assert_eq!(failure.head().map(HistoryHead::revision), Some(1));
        assert_eq!(failure.advances, 0);
        assert_eq!(memory.3.load(Ordering::SeqCst), 0);
        memory.4.point.store(0, Ordering::SeqCst);
        let fresh_cancel = CancellationToken::new();
        let fresh = Control::new(&clock, Duration::from_secs(5), &fresh_cancel);
        assert_eq!(
            executor.run(s, 10, &fresh).await?.head().status(),
            Status::Succeeded
        );
        assert_eq!(
            effects
                .calls
                .lock()
                .map_err(|_| anyhow::anyhow!("effects lock"))?
                .iter()
                .filter(|call| *call == "execute:one")
                .count(),
            1
        );
    }
    Ok(())
}

#[tokio::test]
async fn repeated_crash_negative_probes_stop_before_new_effect_and_extend_by_cas()
-> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let effects = Arc::new(Effects::default());
    let memory = Memory::default();
    let scope = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let c = Control::new(&clock, Duration::from_secs(10), &cancel);
    let capacity = HistoryCapacity::new(9, 32 * 1024 * 1024)?;
    let read = ReadBudget::new(HistoryCapacity::new(30, 64 * 1024 * 1024)?, 1024 * 1024)?;
    let executor = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), effects.clone(), false)?,
        read,
    );
    executor.register(scope, &d, capacity, &c).await?;
    for _ in 0..3 {
        memory.1.store(true, Ordering::SeqCst);
        assert!(
            matches!(executor.run(scope,1,&c).await,Err(e) if e.kind()==ErrorKind::CommitUnknown)
        );
        assert_eq!(executor.run(scope, 1, &c).await?.stop, RunStop::Yielded);
    }
    let blocked = executor.run(scope, 1, &c).await?;
    assert_eq!(
        blocked.stop,
        RunStop::HistoryLimited(HistoryLimit::DurableCapacity)
    );
    assert_eq!(blocked.head().revision(), 6);
    assert!(
        effects
            .applied
            .lock()
            .map_err(|_| Error::new(ErrorKind::Store))?
            .is_empty()
    );
    let next = HistoryCapacity::new(20, 64 * 1024 * 1024)?;
    executor
        .extend_history(scope, blocked.head().revision(), capacity, next, &c)
        .await?;
    assert!(
        matches!(executor.extend_history(scope,blocked.head().revision(),capacity,next,&c).await,Err(e) if e.kind()==ErrorKind::Conflict)
    );
    assert_eq!(
        executor.run(scope, 1, &c).await?.head().status(),
        Status::Succeeded
    );
    Ok(())
}

#[tokio::test]
async fn compensation_retry_requires_new_space_and_never_spends_earlier_steps_reserve()
-> anyhow::Result<()> {
    let d = definition(&["one", "two", "three"])?;
    let effects = Arc::new(Effects::default());
    let memory = Memory::default();
    let scope = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let c = Control::new(&clock, Duration::from_secs(10), &cancel);
    let capacity = HistoryCapacity::new(100, 64 * 1024 * 1024)?;
    let executor = Executor::new(
        memory,
        protection()?,
        registry(d.clone(), effects.clone(), true)?,
        ReadBudget::new(capacity, 4 * 1024 * 1024)?,
    );
    executor
        .register(scope, &d, HistoryCapacity::new(13, 64 * 1024 * 1024)?, &c)
        .await?;
    effects.fail_undo.store(true, Ordering::SeqCst);
    let paused = executor.run(scope, 20, &c).await?;
    assert_eq!(paused.head().status(), Status::CompensationFailed);
    effects.fail_undo.store(true, Ordering::SeqCst);
    let again = executor
        .resume(scope, paused.head().revision(), 20, &c)
        .await?;
    assert_eq!(
        again.stop,
        RunStop::HistoryLimited(HistoryLimit::DurableCapacity)
    );
    assert_eq!(again.head().revision(), paused.head().revision());
    executor
        .extend_history(
            scope,
            again.head().revision(),
            again.head().capacity(),
            capacity,
            &c,
        )
        .await?;
    let retried = executor
        .resume(scope, again.head().revision(), 20, &c)
        .await?;
    assert_eq!(retried.head().status(), Status::CompensationFailed);
    assert_eq!(
        executor
            .resume(scope, retried.head().revision(), 20, &c)
            .await?
            .head()
            .status(),
        Status::Compensated
    );
    Ok(())
}

struct CountingCrypto(Arc<std::sync::atomic::AtomicUsize>);
impl SagaReceiptProtector for CountingCrypto {
    async fn seal(&self, p: &[u8], c: &ReceiptContext) -> Result<Ciphertext, Error> {
        Crypto.seal(p, c).await
    }
    async fn open(
        &self,
        p: &Ciphertext,
        c: &ReceiptContext,
    ) -> Result<rss_data_protection::Plaintext, Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Crypto.open(p, c).await
    }
}
#[tokio::test]
async fn authentication_budget_covers_verification_and_each_compensation_without_reset()
-> anyhow::Result<()> {
    let d = definition(&["one", "two", "three"])?;
    let effects = Arc::new(Effects::default());
    effects.fail_undo.store(true, Ordering::SeqCst);
    let memory = Memory::default();
    let scope = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let c = Control::new(&clock, Duration::from_secs(10), &cancel);
    let setup = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), effects.clone(), true)?,
        read_budget()?,
    );
    setup.register(scope, &d, history_capacity()?, &c).await?;
    let paused = setup.run(scope, 20, &c).await?;
    assert_eq!(paused.head().status(), Status::CompensationFailed);
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let executor = Executor::new(
        memory.clone(),
        protection_with(CountingCrypto(count.clone()))?,
        registry(d, effects, true)?,
        ReadBudget::new(history_capacity()?, 3 * PLAINTEXT_BYTES)?,
    );
    let partial = executor
        .resume(scope, paused.head().revision(), 20, &c)
        .await?;
    assert_eq!(
        partial.stop,
        RunStop::HistoryLimited(HistoryLimit::AuthenticationAllowance)
    );
    assert_eq!(partial.head().status(), Status::Compensating);
    assert_eq!(partial.head().revision(), paused.head().revision() + 3);
    assert_eq!(count.load(Ordering::SeqCst), 3);
    count.store(0, Ordering::SeqCst);
    assert_eq!(
        executor.run(scope, 20, &c).await?.head().status(),
        Status::Compensated
    );
    assert_eq!(count.load(Ordering::SeqCst), 3);
    Ok(())
}

#[tokio::test]
async fn unknown_probes_preserve_pending_forward_and_compensation_history() -> anyhow::Result<()> {
    for compensation in [false, true] {
        let d = definition(&["one", "two"])?;
        let effects = Arc::new(Effects::default());
        effects.unknown_once.store(!compensation, Ordering::SeqCst);
        effects
            .unknown_undo_once
            .store(compensation, Ordering::SeqCst);
        let memory = Memory::default();
        let s = scope()?;
        let clock = Clock::new();
        let cancel = CancellationToken::new();
        let c = Control::new(&clock, Duration::from_secs(10), &cancel);
        let e = Executor::new(
            memory.clone(),
            protection()?,
            registry(d.clone(), effects.clone(), compensation)?,
            read_budget()?,
        );
        e.register(s, &d, HistoryCapacity::new(9, 64 * 1024 * 1024)?, &c)
            .await?;
        assert!(matches!(e.run(s,20,&c).await,Err(e) if e.kind()==ErrorKind::EffectUnknown));
        let before = memory
            .0
            .lock()
            .map_err(|_| ErrorKind::Store)?
            .get(&s)
            .ok_or(ErrorKind::Store)?
            .snapshot
            .clone();
        let applied = effects
            .applied
            .lock()
            .map_err(|_| ErrorKind::Store)?
            .clone();
        let undo = effects.undo.lock().map_err(|_| ErrorKind::Store)?.clone();
        effects.unknown_probe.store(true, Ordering::SeqCst);
        effects.unknown_undo_probe.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            assert!(matches!(e.run(s,20,&c).await,Err(e) if e.kind()==ErrorKind::EffectUnknown));
            let lease = memory.claim(s, Duration::from_secs(30), &c).await?;
            let after = memory.snapshot(&lease, read_budget()?, &c).await?;
            assert_eq!(after.head(), before.head());
            assert_eq!(
                serde_json::to_vec(after.events())?,
                serde_json::to_vec(before.events())?
            );
            assert_eq!(
                *effects.applied.lock().map_err(|_| ErrorKind::Store)?,
                applied
            );
            assert_eq!(*effects.undo.lock().map_err(|_| ErrorKind::Store)?, undo);
        }
    }
    Ok(())
}

#[tokio::test]
async fn registration_requires_the_acknowledged_current_capacity() -> anyhow::Result<()> {
    let d = definition(&["one"])?;
    let memory = Memory::default();
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let c = Control::new(&clock, Duration::from_secs(10), &cancel);
    let a = HistoryCapacity::new(5, 32 * 1024 * 1024)?;
    let b = HistoryCapacity::new(6, 32 * 1024 * 1024)?;
    memory.register(s, &d, a, &c).await?;
    memory.register(s, &d, a, &c).await?;
    assert!(matches!(memory.register(s,&d,b,&c).await,Err(e) if e.kind()==ErrorKind::Conflict));
    let lease = memory.claim(s, Duration::from_secs(30), &c).await?;
    memory.extend_history(&lease, 0, a, b, &c).await?;
    assert!(matches!(memory.register(s,&d,a,&c).await,Err(e) if e.kind()==ErrorKind::Conflict));
    memory.register(s, &d, b, &c).await?;
    Ok(())
}

#[tokio::test]
async fn resume_reports_configured_read_shortfall_before_invocation_exhaustion()
-> anyhow::Result<()> {
    let d = definition(&["one", "two"])?;
    let effects = Arc::new(Effects::default());
    effects.fail_undo.store(true, Ordering::SeqCst);
    let memory = Memory::default();
    let s = scope()?;
    let clock = Clock::new();
    let cancel = CancellationToken::new();
    let c = Control::new(&clock, Duration::from_secs(10), &cancel);
    let setup = Executor::new(
        memory.clone(),
        protection()?,
        registry(d.clone(), effects.clone(), true)?,
        read_budget()?,
    );
    setup.register(s, &d, history_capacity()?, &c).await?;
    let paused = setup.run(s, 20, &c).await?;
    assert_eq!(paused.stop, RunStop::Paused);
    let executor = Executor::new(
        memory,
        protection()?,
        registry(d, effects, true)?,
        ReadBudget::new(history_capacity()?, PLAINTEXT_BYTES)?,
    );
    for _ in 0..2 {
        let report = executor.resume(s, paused.head().revision(), 20, &c).await?;
        assert_eq!(
            report.stop,
            RunStop::HistoryLimited(HistoryLimit::ReadBudget)
        );
        assert_eq!(report.head(), paused.head());
    }
    Ok(())
}

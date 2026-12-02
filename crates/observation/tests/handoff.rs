use rss_contract::Timepoint;
use rss_observation::*;
use rss_request_context::TenantId;
struct SubmitOnly;
impl Authority for SubmitOnly {
    fn authorize(&self, request: Access<'_>) -> Result<(), Error> {
        match request {
            Access::Submit { .. } => Ok(()),
            _ => Err(ErrorKind::Unauthorized.into()),
        }
    }
}
#[test]
fn submission_does_not_grant_journal_access() -> anyhow::Result<()> {
    let tenant = TenantId::parse("00000000-0000-0000-0000-000000000001")?;
    assert_eq!(
        JournalReadGrant::verify(&SubmitOnly, tenant)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Unauthorized)
    );
    Ok(())
}
#[test]
fn only_historically_applicable_records_cross_the_seam() -> anyhow::Result<()> {
    let tenant = TenantId::parse("00000000-0000-0000-0000-000000000001")?;
    let scope = Scope::new(
        tenant,
        Id::new("object")?,
        Registration::new("r")?,
        Id::new("source")?,
        Id::new("dataset")?,
        Epoch::new("e")?,
    );
    let coverage = Coverage::new(
        Id::new("all")?,
        Id::new("v1")?,
        Id::new("catalog")?,
        Id::new("bytes")?,
    );
    for (body, applicable) in [
        (Body::Snapshot(vec![]), true),
        (Body::Partial(vec![]), false),
        (
            Body::Failed {
                code: Id::new("failed")?,
            },
            false,
        ),
        (
            Body::Delta {
                baseline: Id::new("missing")?,
                previous: 0,
                changes: vec![],
            },
            false,
        ),
    ] {
        let batch = Batch::new(
            Id::new("batch")?,
            1,
            Timepoint::try_from(100)?,
            coverage.clone(),
            body,
        )?;
        let policy = Policy::new(10, 1, 10)?;
        let decision = State::initial().advance(&batch, 100, &policy)?;
        let record = Record::from_durable(scope.clone(), batch, 100, policy, decision)?;
        assert_eq!(record.into_applicable().is_ok(), applicable);
    }
    Ok(())
}

#[test]
fn bounded_retention_window() -> Result<(), rss_observation::Error> {
    use rss_observation::{ErrorKind, ScanWindow};
    for limit in [0, 1025, u16::MAX] {
        assert_eq!(
            ScanWindow::new(None, limit).err().map(|error| error.kind()),
            Some(ErrorKind::InvalidInput)
        );
    }
    for limit in [1, 64, 65, 1024] {
        let window = ScanWindow::new(None, limit)?;
        assert_eq!(window.limit(), limit);
        assert_eq!(window.after(), None);
    }
    assert_eq!(ScanWindow::new(Some(u64::MAX), 64)?.after(), Some(u64::MAX));
    Ok(())
}

#[test]
fn retirement_requires_the_exact_scope_and_activation_revision() -> anyhow::Result<()> {
    struct Permitted(Scope, u64);
    impl Authority for Permitted {
        fn authorize(&self, access: Access<'_>) -> Result<(), Error> {
            match access {
                Access::Retire {
                    scope,
                    activation_revision,
                } if *scope == self.0 && activation_revision == self.1 => Ok(()),
                _ => Err(ErrorKind::Unauthorized.into()),
            }
        }
    }
    let target = scope("00000000-0000-0000-0000-000000000001")?;
    let other = scope("00000000-0000-0000-0000-000000000002")?;
    let authority = Permitted(target.clone(), 4);
    let grant = RetirementGrant::verify(&authority, target.clone(), 4)?;
    assert_eq!(grant.scope(), &target);
    assert_eq!(grant.activation_revision(), 4);
    for (stream, revision) in [(other, 4), (target, 3)] {
        assert_eq!(
            RetirementGrant::verify(&authority, stream, revision)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Unauthorized)
        );
    }
    Ok(())
}

fn scope(tenant: &str) -> anyhow::Result<Scope> {
    Ok(Scope::new(
        TenantId::parse(tenant)?,
        Id::new("object")?,
        Registration::new("r")?,
        Id::new("source")?,
        Id::new("facts")?,
        Epoch::new("e")?,
    ))
}

#[test]
fn maintenance_requires_the_authorized_scope_and_both_bounds() -> anyhow::Result<()> {
    struct Permit(Scope, i64, i64);
    impl Authority for Permit {
        fn authorize(&self, request: Access<'_>) -> Result<(), Error> {
            match request {
                Access::Maintain {
                    scope,
                    cutoff,
                    release_through,
                } if scope == &self.0 && (cutoff, release_through) == (self.1, self.2) => Ok(()),
                _ => Err(ErrorKind::Unauthorized.into()),
            }
        }
    }
    let target = scope("00000000-0000-0000-0000-000000000001")?;
    let other = scope("00000000-0000-0000-0000-000000000002")?;
    let auth = Permit(target.clone(), 100, 5);
    let grant = MaintenanceGrant::verify(&auth, target.clone(), 100, 5)?;
    assert_eq!(
        (grant.scope(), grant.cutoff(), grant.release_through()),
        (&target, 100, 5)
    );
    for (s, age, pos) in [(other, 100, 5), (target.clone(), 101, 5), (target, 100, 6)] {
        assert_eq!(
            MaintenanceGrant::verify(&auth, s, age, pos)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Unauthorized)
        );
    }
    Ok(())
}

-- One linked owner at the bound tenant, source and sampled time ($1, $2, $3).
-- A copied sequence can tie. Qualify the winner only after the complete ordering.
SELECT latest.session_id,
 CASE WHEN NOT eligible THEN 'unavailable'
      WHEN latest.department_raw_status <> 'available' THEN coalesce(latest.department_reason,'unavailable')
      WHEN latest.department_observed_at > $3 THEN 'not_yet_valid'
      WHEN latest.department_expires_at <= $3 THEN 'expired'
      ELSE 'available' END AS status,
 CASE WHEN eligible AND latest.department_raw_status='available' THEN least(
   CASE WHEN latest.department_observed_at > $3 THEN latest.department_observed_at END,
   CASE WHEN latest.department_expires_at > $3 THEN latest.department_expires_at END) END AS next_change
FROM LATERAL (
 SELECT s.session_id,s.department_raw_status,s.department_reason,s.department_observed_at,s.department_expires_at,
        s.provider_config_version,s.auth_epoch,s.membership_epoch,s.provider_epoch
 FROM identity_authority.sessions s
 WHERE s.tenant_id=$1::uuid AND s.source_provider_id=$2 AND s.principal_id=owner.principal_id
 ORDER BY s.facts_sequence DESC,s.auth_epoch DESC,s.membership_epoch DESC,s.session_id LIMIT 1
) latest
JOIN identity_authority.accounts a ON a.tenant_id=$1::uuid AND a.principal_id=owner.principal_id
JOIN identity_authority.memberships m ON m.tenant_id=a.tenant_id AND m.principal_id=a.principal_id
JOIN identity_authority.providers p ON p.tenant_id=a.tenant_id AND p.provider_id=$2
CROSS JOIN LATERAL (SELECT a.enabled AND m.active AND p.enabled
 AND p.config_version=latest.provider_config_version AND p.revocation_epoch=latest.provider_epoch
 AND a.auth_epoch=latest.auth_epoch AND m.epoch=latest.membership_epoch AS eligible) eligibility

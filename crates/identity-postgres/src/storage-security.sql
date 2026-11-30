-- Called with a pinned catalog search path after attesting relation/function definitions.
-- Additional business grants compose; administration, delegation and trigger-owned
-- capacity are outside the authority of any service LOGIN.
WITH RECURSIVE reachable(oid) AS (
    SELECT oid FROM pg_roles WHERE rolname=current_user
    UNION
    SELECT m.roleid FROM reachable r JOIN pg_auth_members m ON m.member=r.oid
    WHERE m.inherit_option OR m.set_option OR m.admin_option
), ns AS (
    SELECT oid,nspowner FROM pg_namespace WHERE nspname='identity_authority'
), relations AS (
    SELECT c.* FROM pg_class c JOIN ns ON ns.oid=c.relnamespace WHERE c.relkind='r'
), functions AS (
    SELECT p.* FROM pg_proc p JOIN ns ON ns.oid=p.pronamespace
), protected_grants AS (
    SELECT a.grantee FROM relations t, LATERAL aclexplode(t.relacl) a WHERE a.is_grantable
    UNION ALL
    SELECT a.grantee FROM relations t JOIN pg_attribute col ON col.attrelid=t.oid,
        LATERAL aclexplode(col.attacl) a WHERE a.is_grantable
    UNION ALL
    SELECT a.grantee FROM functions p, LATERAL aclexplode(p.proacl) a WHERE a.is_grantable
), lock_relations(port, relation, columns_used) AS (
    VALUES ('share_host_tenant','tenants',ARRAY['tenant_id']),
           ('share_subject','accounts',ARRAY['tenant_id','principal_id']),
           ('share_subject','memberships',ARRAY['tenant_id','principal_id']),
           ('share_provider','providers',ARRAY['tenant_id','provider_id'])
)
SELECT
    NOT EXISTS (SELECT FROM reachable u JOIN pg_roles r USING(oid) CROSS JOIN ns
        WHERE r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
        OR has_schema_privilege(r.oid,ns.oid,'CREATE,USAGE WITH GRANT OPTION')
        OR EXISTS (SELECT FROM pg_auth_members m WHERE m.member=r.oid AND m.admin_option)
        OR EXISTS (SELECT FROM relations t WHERE t.relowner=r.oid
                   OR has_table_privilege(r.oid,t.oid,'TRUNCATE,TRIGGER'))
        OR EXISTS (SELECT FROM functions p WHERE p.proowner=r.oid)
        OR EXISTS (SELECT FROM protected_grants g WHERE g.grantee IN (0,r.oid))
        OR has_table_privilege(r.oid,'identity_authority.tenant_state','DELETE')
        OR has_column_privilege(r.oid,'identity_authority.tenant_state','occupied','INSERT,UPDATE')
    ) AS safe_role,
    NOT EXISTS (SELECT FROM functions p CROSS JOIN ns
        WHERE (p.prosecdef AND p.proowner<>ns.nspowner)
        OR EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
                   WHERE a.grantee=0 AND a.privilege_type='EXECUTE')
    )
    AND NOT EXISTS (SELECT FROM functions p JOIN lock_relations l ON l.port=p.proname
        WHERE NOT has_schema_privilege(p.proowner,p.pronamespace,'USAGE')
        OR NOT has_any_column_privilege(p.proowner,format('identity_authority.%I',l.relation),'UPDATE')
        OR EXISTS (SELECT FROM unnest(l.columns_used) col WHERE NOT has_column_privilege(
            p.proowner,format('identity_authority.%I',l.relation),col,'SELECT')))
    AND EXISTS (SELECT FROM functions p WHERE p.proname='account_capacity_delta'
        AND has_schema_privilege(p.proowner,p.pronamespace,'USAGE')
        AND has_column_privilege(p.proowner,'identity_authority.tenant_state','occupied','UPDATE')
        AND NOT EXISTS (SELECT FROM unnest(ARRAY['tenant_id','kind','occupied']) col
            WHERE NOT has_column_privilege(p.proowner,'identity_authority.tenant_state',col,'SELECT'))
    ) AS safe_functions

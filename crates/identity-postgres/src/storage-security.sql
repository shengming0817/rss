-- Called with a pinned catalog search path after attesting relation/function definitions.
-- Additional business grants compose; administration, delegation and trigger-owned
-- capacity are outside the authority of any service LOGIN.
-- Role attributes require SET ROLE. PostgreSQL's privilege predicates below
-- also account for object rights inherited by each selectable role.
-- ref: postgres/postgres src/backend/utils/adt/acl.c@REL_17_6
WITH selectable AS (
    SELECT r.* FROM pg_roles r WHERE pg_has_role(current_user,r.oid,'SET')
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
), definer_columns(relation, privilege, columns_used) AS (
    -- advance_directory_revision upserts its counter. personnel_facts reads
    -- the following columns; the schema owner may hold column-level grants.
    VALUES ('directory_revisions','INSERT',ARRAY['tenant_id','kind','source','value']),
           ('directory_revisions','UPDATE',ARRAY['value']),
           ('directory_revisions','SELECT',ARRAY['tenant_id','kind','source','value']),
           ('tenants','SELECT',ARRAY['tenant_id']),
           ('deployment','SELECT',ARRAY['authority_id']),
           ('accounts','SELECT',ARRAY['tenant_id','principal_id','enabled','auth_epoch']),
           ('memberships','SELECT',ARRAY['tenant_id','principal_id','active','epoch']),
           ('providers','SELECT',ARRAY['tenant_id','provider_id','enabled','config_version','revocation_epoch']),
           ('external_identities','SELECT',ARRAY['tenant_id','principal_id','provider_id']),
           ('profile_observations','SELECT',ARRAY['tenant_id','principal_id','source','value','snapshot_id','sequence',
                                                'source_revision','collected_at','config_version','source_epoch','observed_at','expires_at']),
           ('sessions','SELECT',ARRAY['tenant_id','principal_id','source_provider_id','auth_facts','facts_sequence',
                                     'auth_epoch','membership_epoch','provider_epoch','provider_config_version','session_id'])
)
SELECT
    NOT EXISTS (SELECT FROM selectable r CROSS JOIN ns
        WHERE r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication
        OR has_parameter_privilege(r.oid,'session_replication_role','SET')
        OR has_schema_privilege(r.oid,ns.oid,'CREATE,USAGE WITH GRANT OPTION')
        OR pg_has_role(r.oid,ns.nspowner,'USAGE')
        OR EXISTS (SELECT FROM pg_auth_members m WHERE m.admin_option AND pg_has_role(r.oid,m.member,'USAGE'))
        OR EXISTS (SELECT FROM relations t WHERE pg_has_role(r.oid,t.relowner,'USAGE')
                   OR has_table_privilege(r.oid,t.oid,'TRUNCATE,TRIGGER,MAINTAIN')
                   OR has_any_column_privilege(r.oid,t.oid,'REFERENCES'))
        OR EXISTS (SELECT FROM functions p WHERE pg_has_role(r.oid,p.proowner,'USAGE')
                   OR (p.prosecdef AND p.prorettype='trigger'::regtype AND has_function_privilege(r.oid,p.oid,'EXECUTE')))
        OR EXISTS (SELECT FROM protected_grants g WHERE g.grantee=0 OR pg_has_role(r.oid,g.grantee,'USAGE'))
        OR has_table_privilege(r.oid,'identity_authority.directory_revisions','DELETE')
        OR has_any_column_privilege(r.oid,'identity_authority.directory_revisions','INSERT,UPDATE')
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
    )
    AND NOT EXISTS (SELECT FROM ns CROSS JOIN definer_columns d CROSS JOIN unnest(d.columns_used) col
        WHERE NOT has_column_privilege(ns.nspowner,format('identity_authority.%I',d.relation),col,d.privilege))
    AND (SELECT has_function_privilege(nspowner,'identity_authority.profile_path_scalar(jsonb,text[])','EXECUTE') FROM ns)
    AS safe_functions

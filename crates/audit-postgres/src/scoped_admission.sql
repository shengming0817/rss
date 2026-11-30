WITH reachable AS MATERIALIZED (
    SELECT r.* FROM pg_roles r WHERE pg_has_role(current_user,r.oid,'SET') OR pg_has_role(current_user,r.oid,'USAGE')
), schemas AS MATERIALIZED (
    SELECT * FROM pg_namespace WHERE nspname IN ('rss_audit','rss_audit_writer','rss_ledger','rss_audit_crypto')
), relations AS MATERIALIZED (
    SELECT c.* FROM pg_class c JOIN schemas n ON c.relnamespace=n.oid WHERE c.relkind IN ('r','p','S','v','m','f')
), funcs AS MATERIALIZED (
    SELECT p.*,n.nspname FROM pg_proc p JOIN schemas n ON p.pronamespace=n.oid
    WHERE n.nspname<>'rss_audit_crypto'
), allowed AS (
    SELECT p.oid FROM funcs p WHERE p.nspname='rss_audit_writer' AND p.proname=ANY($1::text[])
)
SELECT current_setting('server_encoding')='UTF8' AND session_user=current_user AND (SELECT oid FROM pg_roles WHERE rolname=current_user)=(SELECT usesysid FROM pg_stat_activity WHERE pid=pg_backend_pid())
AND NOT EXISTS (SELECT FROM reachable r WHERE r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolreplication
    OR r.rolcreatedb OR (r.rolcanlogin AND r.rolname<>current_user) OR left(r.rolname,3)='pg_')
AND NOT EXISTS (SELECT FROM pg_auth_members m JOIN reachable r ON r.oid=m.member WHERE m.admin_option)
AND (SELECT count(*)=2 AND count(DISTINCT n.nspowner)=1 FROM schemas n JOIN pg_roles r ON r.oid=n.nspowner
    WHERE n.nspname IN ('rss_audit','rss_audit_writer') AND NOT (r.rolcanlogin OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolreplication))
AND NOT EXISTS (SELECT FROM schemas n CROSS JOIN reachable r WHERE n.nspowner=r.oid
    OR has_schema_privilege(r.oid,n.oid,'CREATE,USAGE WITH GRANT OPTION'))
AND has_schema_privilege(current_user,(SELECT oid FROM schemas WHERE nspname='rss_audit_writer'),'USAGE')
AND NOT EXISTS (SELECT FROM relations c CROSS JOIN reachable r WHERE
    CASE WHEN c.relkind='S' THEN has_sequence_privilege(r.oid,c.oid,'SELECT,UPDATE,USAGE')
    ELSE has_table_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      OR has_any_column_privilege(r.oid,c.oid,'SELECT,INSERT,UPDATE,REFERENCES')
      OR CASE WHEN current_setting('server_version_num')::integer>=170000 THEN has_table_privilege(r.oid,c.oid,'MAINTAIN') ELSE false END END)
AND (SELECT count(*)=cardinality($1) FROM allowed)
AND NOT EXISTS (SELECT FROM funcs p CROSS JOIN reachable r WHERE
    (p.oid NOT IN (SELECT oid FROM allowed) AND has_function_privilege(r.oid,p.oid,'EXECUTE'))
    OR has_function_privilege(r.oid,p.oid,'EXECUTE WITH GRANT OPTION'))
AND NOT EXISTS (SELECT FROM allowed p WHERE NOT has_function_privilege(current_user,p.oid,'EXECUTE'))
AND NOT EXISTS (SELECT FROM funcs p CROSS JOIN LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
    WHERE a.grantee=0)
AND NOT EXISTS (SELECT FROM relations c JOIN schemas n ON c.relnamespace=n.oid WHERE
    c.relowner<>n.nspowner OR c.relpersistence<>'p' OR c.relkind NOT IN ('r','S') OR c.relispartition OR c.relhassubclass)
AND NOT EXISTS (SELECT FROM relations c WHERE c.relkind='r' AND c.relnamespace IN
    (SELECT oid FROM schemas WHERE nspname IN ('rss_audit','rss_ledger')) AND
    (NOT c.relrowsecurity OR NOT c.relforcerowsecurity OR
     (SELECT count(*)=1 AND bool_and(polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid] AND
          pg_get_expr(polqual,polrelid)=$2 AND pg_get_expr(polwithcheck,polrelid)=$2)
      FROM pg_policy WHERE polrelid=c.oid) IS DISTINCT FROM true))
AND NOT EXISTS (SELECT FROM funcs p JOIN schemas n ON p.pronamespace=n.oid JOIN pg_roles o ON o.oid=p.proowner
    WHERE p.proowner<>n.nspowner OR o.rolcanlogin OR o.rolsuper OR o.rolbypassrls OR o.rolcreaterole OR o.rolreplication)
AND NOT EXISTS (SELECT FROM relations c JOIN pg_trigger tr ON tr.tgrelid=c.oid WHERE NOT tr.tgisinternal)
AND (SELECT count(*)=1 AND bool_and(c.relname='grants' AND c.relkind='r' AND NOT c.relrowsecurity)
     FROM relations c JOIN schemas n ON c.relnamespace=n.oid WHERE n.nspname='rss_audit_writer')
AND (SELECT array_agg(a.attname||':'||format_type(a.atttypid,a.atttypmod)||':'||a.attnotnull::text ORDER BY a.attnum)
       = ARRAY['scope_id:uuid:true','login:regrole:true','source_id:text:true','contract_id:text:true','major:bigint:true',
         'schema_digest:text:true','action:text:true','key_id:text:false','write_key:bytea:false']
     AND bool_and(NOT a.attisdropped AND NOT a.atthasdef AND a.attgenerated='' AND a.attidentity=''
         AND CASE WHEN a.attname IN ('source_id','contract_id','action','schema_digest') THEN a.attcollation='pg_catalog."C"'::regcollation ELSE true END)
     FROM pg_attribute a WHERE a.attrelid='rss_audit_writer.grants'::regclass AND a.attnum>0)
AND (SELECT count(*)=5 AND bool_and(k.convalidated AND NOT k.condeferrable)
     AND count(*) FILTER (WHERE k.contype='p' AND k.conkey=ARRAY[1::smallint])=1
     AND count(*) FILTER (WHERE k.contype='u' AND k.conkey=ARRAY[2::smallint])=1
     AND array_agg(regexp_replace(pg_get_expr(k.conbin,k.conrelid),'[()[:space:]'']|::bigint','','g') ORDER BY k.conkey)
         FILTER (WHERE k.contype='c')=ARRAY['major>=1ANDmajor<=4294967295','key_idISNULL=write_keyISNULL','octet_lengthwrite_key=32']
     FROM pg_constraint k WHERE k.conrelid='rss_audit_writer.grants'::regclass AND k.contype<>'n')
AND (SELECT count(*)=2 AND bool_and(i.indisunique AND i.indisvalid AND i.indisready AND i.indislive AND i.indimmediate
         AND i.indpred IS NULL AND i.indexprs IS NULL AND i.indnkeyatts=1 AND i.indnatts=1)
     FROM pg_index i WHERE i.indrelid='rss_audit_writer.grants'::regclass)
AS valid

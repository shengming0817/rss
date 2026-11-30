WITH namespace AS (SELECT * FROM pg_namespace WHERE nspname='rss_device_command'),
rels AS (SELECT c.* FROM pg_class c JOIN namespace n ON n.oid=c.relnamespace WHERE c.relname IN ('commands','authorities')),
tenant_predicate(value) AS (VALUES ($predicate$(tenant_id = (NULLIF(current_setting('rss.tenant_id'::text, true), ''::text))::uuid)$predicate$)),
checks(priority,reason,valid) AS (VALUES
 (1,'revision',
    (SELECT obj_description(oid,'pg_namespace')='rss-device-command-postgres:1' FROM namespace)
    AND (SELECT count(*)=2 FROM rels)),
 (2,'relations',
    (SELECT bool_and(relkind='r' AND relpersistence='p' AND relowner=(SELECT nspowner FROM namespace)) FROM rels)
    AND EXISTS(SELECT FROM pg_index i WHERE i.indexrelid=to_regclass('rss_device_command.command_active_page')
        AND i.indrelid=to_regclass('rss_device_command.commands') AND i.indisvalid AND i.indisready
        AND (SELECT am.amname FROM pg_class c JOIN pg_am am ON am.oid=c.relam WHERE c.oid=i.indexrelid)='btree'
        AND i.indnkeyatts=3 AND i.indnatts=3 AND NOT i.indisunique
        AND i.indoption='0 0 0'::int2vector
        AND NOT EXISTS(SELECT FROM unnest(i.indclass) k JOIN pg_opclass op ON op.oid=k WHERE NOT op.opcdefault)
        AND pg_get_expr(i.indpred,i.indrelid)='(terminal_at IS NULL)'
        AND pg_get_indexdef(i.indexrelid,1,true)='tenant_id' AND pg_get_indexdef(i.indexrelid,2,true)='device_id'
        AND pg_get_indexdef(i.indexrelid,3,true)='command_id'
        AND i.indcollation[2]='pg_catalog."C"'::regcollation)
    AND NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid IN(SELECT oid FROM rels) AND NOT tgisinternal)
    AND NOT EXISTS(SELECT FROM pg_rewrite WHERE ev_class IN(SELECT oid FROM rels))),
 (3,'rls_policy',(SELECT bool_and(relrowsecurity AND relforcerowsecurity) FROM rels)
    AND NOT EXISTS (
        SELECT FROM (SELECT oid,'tenant_scope'::name AS name FROM rels) e
        FULL JOIN (SELECT * FROM pg_policy WHERE polrelid IN(SELECT oid FROM rels)) p
        ON e.oid=p.polrelid AND e.name=p.polname
        WHERE e.oid IS NULL OR p.oid IS NULL OR NOT p.polpermissive OR p.polcmd<>'*'
        OR p.polroles IS DISTINCT FROM ARRAY[0]::oid[]
        OR pg_get_expr(p.polqual,p.polrelid) IS DISTINCT FROM (SELECT value FROM tenant_predicate)
        OR pg_get_expr(p.polwithcheck,p.polrelid) IS DISTINCT FROM (SELECT value FROM tenant_predicate)))
)
SELECT reason FROM checks WHERE NOT coalesce(valid,false) ORDER BY priority LIMIT 1

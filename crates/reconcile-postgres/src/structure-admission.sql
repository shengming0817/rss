
WITH relations AS (
    SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='rss_reconcile' AND c.relname IN ('targets','resources','target_resources','scans')
), expected_checks(definition) AS (VALUES
    ('CHECK (((failures >= 0) AND (failures <= ''4294967295''::bigint)))'),
    ('CHECK (((token IS NULL) = (lease_until IS NULL)))'),
    ('CHECK (((token IS NULL) OR (next_run IS NOT NULL)))'),
    ('CHECK ((entity ~ ''^[A-Za-z0-9_.:-]{1,255}$''::text))'),
    ('CHECK ((epoch >= 0))'),
    ('CHECK ((reconciler ~ ''^[A-Za-z0-9_.:-]{1,255}$''::text))'),
    ('CHECK ((result = ANY (ARRAY[''pending''::text, ''running''::text, ''applied''::text, ''converged''::text, ''retry''::text, ''suspended''::text])))'),
    ('CHECK ((wake_version > 0))'),
    ('CHECK ((binding_revision >= 0))'),
    ('CHECK ((((next_run IS NULL) = (queue_ticket IS NULL)) AND ((queue_ticket IS NULL) OR (queue_ticket > 0))))')
)
SELECT
(SELECT array_agg(attname::text ORDER BY attnum) = ARRAY['tenant_id','reconciler','entity','wake_version','epoch','token','lease_until','next_run','failures','result','binding_revision','queue_ticket']
         AND array_agg(format_type(atttypid,atttypmod) ORDER BY attnum)=ARRAY['uuid','text','text','bigint','bigint','uuid','timestamp with time zone','timestamp with time zone','bigint','text','bigint','bigint']
         AND array_agg(attnotnull ORDER BY attnum)=ARRAY[true,true,true,true,true,false,false,false,true,true,true,false]
         FROM pg_attribute WHERE attrelid='rss_reconcile.targets'::regclass AND attnum>0 AND NOT attisdropped)
    AND (SELECT count(*)=1 AND bool_and(pg_get_constraintdef(oid)='PRIMARY KEY (tenant_id, reconciler, entity)') FROM pg_constraint WHERE conrelid='rss_reconcile.targets'::regclass AND contype='p')
    AND (SELECT bool_and(convalidated) AND
         array_agg(pg_get_constraintdef(oid) ORDER BY pg_get_constraintdef(oid)) =
             (SELECT array_agg(definition ORDER BY definition) FROM expected_checks)
         FROM pg_constraint WHERE conrelid='rss_reconcile.targets'::regclass AND contype='c')
    AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid='rss_reconcile.targets'::regclass AND NOT tgisinternal)
    AND (SELECT obj_description(oid,'pg_namespace') ~ '^rss-reconcile-postgres:1:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
         FROM pg_namespace WHERE nspname='rss_reconcile')
    AND (SELECT count(*)=4 AND bool_and(relrowsecurity AND relforcerowsecurity) FROM relations)
    AND NOT EXISTS (
        SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        JOIN pg_roles owner ON owner.oid=p.proowner
        WHERE n.nspname='rss_reconcile' AND
            p.prosecdef AND (owner.rolsuper OR owner.rolbypassrls)
    )
    AND NOT EXISTS (
        SELECT FROM relations c LEFT JOIN pg_policy p ON p.polrelid=c.oid
        GROUP BY c.oid HAVING count(p.oid)<>1 OR bool_and(p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0::oid]
          AND pg_get_expr(p.polqual,p.polrelid)=pg_get_expr(p.polwithcheck,p.polrelid)
          AND pg_get_expr(p.polqual,p.polrelid)='(tenant_id = (NULLIF(current_setting(''rss.tenant_id''::text, true), ''''::text))::uuid)') IS NOT TRUE
    )

-- PostgreSQL canonical V1 catalog descriptors; compatibility owner is this adapter.
WITH relations AS (
 SELECT c.* FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
 WHERE n.nspname='rss_ledger' AND c.relkind='r'
), funcs AS (
 SELECT p.* FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='rss_ledger'
), checks(priority,reason,valid) AS (VALUES
(1,'schema',(SELECT obj_description(oid,'pg_namespace')='rss-ledger-postgres:1' FROM pg_namespace WHERE nspname='rss_ledger')),
(2,'schema',(SELECT count(*)=2 AND bool_and(relname IN ('heads','entries') AND relpersistence='p') FROM relations)),
(3,'functions',(SELECT count(*)=2 AND bool_and(prosecdef AND proconfig IS NOT DISTINCT FROM ARRAY['search_path=pg_catalog, pg_temp'] AND ((proname='prepare_append' AND prorettype=(SELECT reltype FROM relations WHERE relname='heads') AND pronargs=4) OR (proname='insert_entries' AND prorettype='void'::regtype AND pronargs=9))) FROM funcs)),
(4,'rls',(SELECT count(*)=2 AND bool_and(polname='tenant_scope' AND polcmd='*' AND polpermissive AND polroles=ARRAY[0::oid] AND pg_get_expr(polqual,polrelid)=pg_get_expr(polwithcheck,polrelid) AND pg_get_expr(polqual,polrelid)='(tenant_id = (NULLIF(current_setting(''rss.tenant_id''::text, true), ''''::text))::uuid)') FROM pg_policy WHERE polrelid IN (SELECT oid FROM relations))),
(5,'columns',(SELECT count(*)=15 AND bool_and(attgenerated='' AND attidentity='') FROM pg_attribute WHERE attrelid IN(SELECT oid FROM relations) AND attnum>0 AND NOT attisdropped)),
-- PG18 catalogs NOT NULL here too. Check validity for every row and nullability with the columns below.
(6,'constraints',(SELECT bool_and(convalidated)
 AND count(*) FILTER (WHERE contype<>'n')=18
 AND count(DISTINCT (conrelid,pg_get_constraintdef(oid))) FILTER (WHERE contype<>'n')=18
 FROM pg_constraint WHERE conrelid IN(SELECT oid FROM relations))),
(7,'columns',NOT EXISTS (
 SELECT FROM (
    SELECT c.relname::text,a.attname::text,format_type(a.atttypid,a.atttypmod),a.attnotnull
    FROM pg_attribute a JOIN relations c ON c.oid=a.attrelid WHERE a.attnum>0 AND NOT a.attisdropped
    EXCEPT VALUES
    ('heads','tenant_id','uuid',true),('heads','chain_id','text',true),('heads','key_id','text',true),('heads','encoding_version','smallint',true),('heads','seq','bigint',false),('heads','tag','bytea',true),
    ('entries','tenant_id','uuid',true),('entries','chain_id','text',true),('entries','record_id','text',true),('entries','seq','bigint',true),('entries','previous_tag','bytea',true),('entries','tag','bytea',true),('entries','payload','bytea',true),('entries','encoding_version','smallint',true),('entries','key_id','text',true)
 ) invalid_columns
)),
(8,'columns',NOT EXISTS(SELECT FROM pg_attribute a JOIN relations c ON c.oid=a.attrelid WHERE a.attnum>0 AND a.atthasdef)),
(9,'functions',NOT EXISTS(SELECT FROM funcs WHERE (proname,oidvectortypes(proargtypes)) NOT IN (('prepare_append','uuid, text, text, smallint'),('insert_entries','uuid, text, text, smallint, text[], bigint[], bytea[], bytea[], bytea[]')))),
(10,'functions',NOT EXISTS(SELECT FROM pg_trigger WHERE tgrelid IN(SELECT oid FROM relations) AND NOT tgisinternal)),
(11,'constraints',NOT EXISTS (
 SELECT FROM (
    SELECT c.relname::text,pg_get_constraintdef(k.oid) FROM pg_constraint k JOIN relations c ON c.oid=k.conrelid
    WHERE k.contype NOT IN ('n','f')
    EXCEPT VALUES
    ('entries',$d$CHECK (((seq <> 0) OR (previous_tag = decode(repeat('00'::text, 32), 'hex'::text))))$d$),
    ('entries','CHECK ((encoding_version = 1))'),
    ('entries','CHECK (((octet_length(key_id) >= 1) AND (octet_length(key_id) <= 255)))'),
    ('entries','CHECK ((octet_length(payload) <= 1048576))'),
    ('entries','PRIMARY KEY (tenant_id, chain_id, seq)'),
    ('entries','CHECK ((octet_length(previous_tag) = 32))'),
    ('entries','CHECK (((octet_length(record_id) >= 1) AND (octet_length(record_id) <= 514)))'),
    ('entries','CHECK ((seq >= 0))'),('entries','CHECK ((octet_length(tag) = 32))'),
    ('entries','UNIQUE (tenant_id, chain_id, record_id)'),
    ('heads','CHECK (((octet_length(chain_id) >= 1) AND (octet_length(chain_id) <= 255)))'),
    ('heads',$d$CHECK (((seq IS NOT NULL) OR (tag = decode(repeat('00'::text, 32), 'hex'::text))))$d$),
    ('heads','CHECK ((encoding_version = 1))'),
    ('heads','CHECK (((octet_length(key_id) >= 1) AND (octet_length(key_id) <= 255)))'),
    ('heads','PRIMARY KEY (tenant_id, chain_id)'),('heads','CHECK ((seq >= 0))'),('heads','CHECK ((octet_length(tag) = 32))')
 ) invalid_constraints
)
),
-- Foreign keys deparse differently when the referenced schema is on search_path.
(11,'constraints',(SELECT count(*)=1 AND bool_and((
    src.relname='entries' AND k.confrelid=(SELECT oid FROM relations WHERE relname='heads')
    AND k.conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=k.conrelid AND attname='tenant_id'),
                       (SELECT attnum FROM pg_attribute WHERE attrelid=k.conrelid AND attname='chain_id')]
    AND k.confkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=k.confrelid AND attname='tenant_id'),
                        (SELECT attnum FROM pg_attribute WHERE attrelid=k.confrelid AND attname='chain_id')]
    AND k.confupdtype='a' AND k.confdeltype='a' AND k.confmatchtype='s'
    AND NOT k.condeferrable AND NOT k.condeferred AND k.convalidated) IS TRUE)
 FROM pg_constraint k JOIN relations src ON src.oid=k.conrelid WHERE k.contype='f')),
(12,'rls',(SELECT bool_and(relrowsecurity AND relforcerowsecurity) FROM relations))
) SELECT reason FROM checks WHERE valid IS DISTINCT FROM true ORDER BY priority LIMIT 1

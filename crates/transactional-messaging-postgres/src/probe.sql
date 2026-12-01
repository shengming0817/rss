-- Probe only the package-owned schema. Existing public tables are intentionally irrelevant.
WITH relay_role AS (
  SELECT oid FROM pg_roles WHERE rolname = 'rss_tmsg_relay'
),
columns(relation, name, type, nullable) AS (VALUES
 ('inbox','tenant_id','uuid',false), ('inbox','message_id','text',false),
 ('inbox','consumer_group','text',false), ('inbox','contract','text',false),
 ('inbox','lease_token','uuid',false), ('inbox','lease_until','timestamp with time zone',false),
 ('inbox','receive_count','bigint',false), ('inbox','fingerprint','bytea',true), ('inbox','disposition','text',true),
 ('outbox_partitions','tenant_id','uuid',false), ('outbox_partitions','domain','text',false),
 ('outbox_partitions','partition_key','text',false), ('outbox_partitions','last_sequence','bigint',false),
 ('outbox_partitions','prepared_by','xid8',false), ('outbox_partitions','declared','boolean',false), ('outbox','partition_seq','bigint',true),
 ('outbox','partition_head','boolean',false), ('outbox','seq','bigint',false), ('outbox','tenant_id','uuid',false), ('outbox','message_id','text',false),
 ('outbox','domain','text',false), ('outbox','partition_key','text',true), ('outbox','envelope','jsonb',false), ('outbox','payload','bytea',true), ('outbox','body_digest','bytea',true), ('outbox','authored_evidence','bytea',true), ('outbox','body_retired','boolean',false),
 ('outbox','source_epoch','bigint',false), ('outbox','source_target','bytea',false), ('outbox','source_lineage','bytea',false),
 ('outbox','projected_group','text',true), ('outbox','attempt_id','uuid',true), ('outbox','settlement_disposition','text',true), ('outbox','head_digest','bytea',false), ('outbox','source_corrupt','boolean',false),
 ('outbox','fingerprint','bytea',false), ('outbox','status','text',false), ('outbox','retry_count','integer',false),
 ('outbox','retry_after','timestamp with time zone',false), ('outbox','lease_token','uuid',true),
 ('outbox','lease_until','timestamp with time zone',true), ('outbox','automatic_retry_deadline','timestamp with time zone',true), ('outbox','recovery_version','bigint',false)),
functions(signature) AS (VALUES
 ('rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint)'),
 ('rss_transactional_messaging.next_outbox_wakeup(uuid,text)'),
 ('rss_transactional_messaging.outbox_lease(uuid,bigint,uuid,bigint,bigint,uuid)'),
 ('rss_transactional_messaging.settle_outbox(uuid,bigint,uuid,bigint,text,uuid,text)')),
write_functions(signature,result) AS (VALUES
 ('rss_transactional_messaging.prepare_outbox_partitions(jsonb)','void'::regtype),
 ('rss_transactional_messaging.append_outbox(bytea,jsonb)','text'::regtype)),
tenant_predicate(value) AS (VALUES ($predicate$(tenant_id = (NULLIF(current_setting('rss.tenant_id'::text, true), ''::text))::uuid)$predicate$)),
expected_policies(relation, name, roles, predicate, permissive) AS (
 SELECT 'rss_transactional_messaging.inbox'::regclass, 'inbox_tenant', ARRAY[0]::oid[], value, true FROM tenant_predicate
 UNION ALL SELECT 'rss_transactional_messaging.outbox'::regclass, 'outbox_tenant', ARRAY[0]::oid[], value, true FROM tenant_predicate
 UNION ALL SELECT 'rss_transactional_messaging.outbox_partitions'::regclass, 'outbox_partition_tenant', ARRAY[0]::oid[], value, true FROM tenant_predicate
 UNION ALL SELECT 'rss_transactional_messaging.outbox'::regclass, 'outbox_relay', ARRAY[oid], 'true', true FROM relay_role
), actual_policies AS (
 SELECT * FROM pg_policy WHERE polrelid IN ('rss_transactional_messaging.inbox'::regclass, 'rss_transactional_messaging.outbox'::regclass, 'rss_transactional_messaging.outbox_partitions'::regclass)
), expected_constraints(relation, name, definition) AS (VALUES
 ('inbox', 'inbox_pkey', 'PRIMARY KEY (tenant_id, message_id, consumer_group)'),
 ('inbox', 'inbox_receipt_shape', 'CHECK ((((fingerprint IS NULL) AND (disposition IS NULL)) OR ((fingerprint IS NOT NULL) AND (octet_length(fingerprint) = 32) AND (disposition IS NOT NULL) AND (disposition = ANY (ARRAY[''succeeded''::text, ''rejected_permanent''::text, ''rejected_invariant''::text])))))'),
 ('inbox', 'inbox_receive_count_check', 'CHECK ((receive_count > 0))'),
 ('outbox', 'outbox_settlement_shape', 'CHECK (((settlement_disposition IS NULL) OR ((attempt_id IS NOT NULL) AND (settlement_disposition = ANY (ARRAY[''published''::text, ''retry''::text, ''dead_letter''::text, ''source_corrupt''::text])))))'),
 ('outbox', 'outbox_source_epoch_check', 'CHECK ((source_epoch > 0))'),
 ('outbox', 'outbox_source_target_check', 'CHECK ((octet_length(source_target) = 16))'),
 ('outbox', 'outbox_source_lineage_check', 'CHECK ((octet_length(source_lineage) = 16))'),
 ('outbox', 'outbox_head_digest_length', 'CHECK ((octet_length(head_digest) = 32))'),
 ('outbox', 'outbox_corruption_state', 'CHECK (((NOT source_corrupt) OR (status = ANY (ARRAY[''dead_letter''::text, ''resolved''::text]))))'),
 ('outbox', 'outbox_body_shape', 'CHECK ((((payload IS NULL) = body_retired) AND ((NOT body_retired) OR ((status = ''published''::text) AND (body_digest IS NOT NULL) AND (authored_evidence IS NOT NULL)))))'),
 ('outbox', 'outbox_fingerprint_length', 'CHECK ((octet_length(fingerprint) = 32))'),
 ('outbox', 'outbox_publishing_lineage', 'CHECK (((status <> ''publishing''::text) OR (claim_lineage IS NOT NULL)))'),
 ('outbox', 'outbox_lease_shape', 'CHECK (((status = ''publishing''::text) = ((lease_token IS NOT NULL) AND (lease_until IS NOT NULL))))'),
 ('outbox', 'outbox_recovery_version_check', 'CHECK ((recovery_version > 0))'),
 ('outbox_partitions', 'outbox_partitions_pkey', 'PRIMARY KEY (tenant_id, domain, partition_key)'),
 ('outbox_partitions', 'outbox_partitions_last_sequence_check', 'CHECK ((last_sequence >= 0))'),
 ('outbox', 'outbox_partition_sequence_shape', 'CHECK ((((partition_key IS NULL) = (partition_seq IS NULL)) AND ((partition_seq IS NULL) OR (partition_seq > 0))))'),
 ('outbox', 'outbox_pkey', 'PRIMARY KEY (seq)'),
 ('outbox', 'outbox_retry_count_check', 'CHECK ((retry_count >= 0))'),
 ('outbox', 'outbox_status_check', 'CHECK ((status = ANY (ARRAY[''pending''::text, ''publishing''::text, ''published''::text, ''dead_letter''::text, ''resolved''::text])))'),
 ('outbox', 'outbox_tenant_id_message_id_key', 'UNIQUE (tenant_id, message_id)')
), expected_defaults(relation, name, expression) AS (VALUES
 ('outbox_partitions','last_sequence','0'), ('outbox_partitions','declared','true'), ('outbox','recovery_version','1'), ('inbox','receive_count','1'), ('outbox','status', $$'pending'::text$$),
 ('outbox','source_corrupt','false'), ('outbox','retry_count','0'), ('outbox','retry_after','clock_timestamp()')
), head_indexes(name,keys,predicate,unique_head) AS (VALUES
 ('outbox_unfinished_partition',ARRAY['tenant_id','domain','partition_key','partition_seq'],'((partition_key IS NOT NULL) AND (status <> ALL (ARRAY[''published''::text, ''resolved''::text])))',false),
 ('outbox_one_head',ARRAY['tenant_id','domain','partition_key'],'partition_head',true),
 ('outbox_pending_due',ARRAY['tenant_id','domain','retry_after','seq'],'((partition_head OR (partition_key IS NULL)) AND (status = ''pending''::text))',false),
 ('outbox_lease_due',ARRAY['tenant_id','domain','claim_epoch','claim_lineage','greatest(retry_after, lease_until)','seq'],'((partition_head OR (partition_key IS NULL)) AND (status = ''publishing''::text))',false),
 ('outbox_publishing_retry',ARRAY['tenant_id','domain','retry_after','seq'],'((partition_head OR (partition_key IS NULL)) AND (status = ''publishing''::text))',false),
 ('outbox_original_pending_due',ARRAY['tenant_id','domain','source_epoch','source_target','source_lineage','retry_after','seq'],'((partition_head OR (partition_key IS NULL)) AND (status = ''pending''::text))',false),
 ('outbox_original_lease_due',ARRAY['tenant_id','domain','source_epoch','source_target','source_lineage','claim_epoch','claim_lineage','greatest(retry_after, lease_until)','seq'],'((partition_head OR (partition_key IS NULL)) AND (status = ''publishing''::text))',false),
 ('outbox_original_stale_retry',ARRAY['tenant_id','domain','source_epoch','source_target','source_lineage','claim_epoch','claim_lineage','retry_after'],'((partition_head OR (partition_key IS NULL)) AND (status = ''publishing''::text))',false),
 ('outbox_original_publishing_retry',ARRAY['tenant_id','domain','source_epoch','source_target','source_lineage','retry_after','seq'],'((partition_head OR (partition_key IS NULL)) AND (status = ''publishing''::text))',false),
 ('outbox_original_dead_letters',ARRAY['tenant_id','domain','source_epoch','source_target','source_lineage'],'(status = ''dead_letter''::text)',false),
 ('outbox_published_body',ARRAY['tenant_id','seq'],'((status = ''published''::text) AND (payload IS NOT NULL))',false),
 ('outbox_stale_retry',ARRAY['tenant_id','domain','claim_epoch','claim_lineage','retry_after'],'((partition_head OR (partition_key IS NULL)) AND (status = ''publishing''::text))',false)
), checks(reason, valid) AS (VALUES
 ('constraints', NOT EXISTS(SELECT FROM head_indexes e LEFT JOIN pg_index i
   ON i.indexrelid=to_regclass('rss_transactional_messaging.'||e.name)
  LEFT JOIN pg_class c ON c.oid=i.indexrelid
  WHERE i.indexrelid IS NULL OR i.indrelid<>'rss_transactional_messaging.outbox'::regclass
   OR NOT i.indisvalid OR NOT i.indisready OR i.indisunique<>e.unique_head
   OR c.relam<>(SELECT oid FROM pg_am WHERE amname='btree')
   OR pg_get_expr(i.indpred,i.indrelid) IS DISTINCT FROM e.predicate
   OR ARRAY(SELECT lower(pg_get_indexdef(i.indexrelid,k,true)) FROM generate_series(1,i.indnatts) k)<>e.keys)),
 ('functions', EXISTS(SELECT FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid
  WHERE t.tgrelid='rss_transactional_messaging.outbox'::regclass AND t.tgname='refresh_outbox_head'
   AND t.tgenabled='O' AND t.tgtype=17 AND NOT t.tgisinternal AND t.tgqual IS NULL
   AND t.tgattr::text=(SELECT attnum::text FROM pg_attribute WHERE attrelid=t.tgrelid AND attname='status')
   AND p.prosrc=$1::text AND p.provolatile='v' AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='plpgsql')
   AND p.oid=to_regprocedure('rss_transactional_messaging.refresh_outbox_head()')
   AND p.prosecdef AND p.proowner=(SELECT oid FROM relay_role)
   AND p.proconfig=ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp'])),
 ('functions', pg_get_function_result(to_regprocedure('rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint)'))
   IS NOT DISTINCT FROM 'TABLE(seq bigint, tenant_id uuid, message_id text, domain text, partition_key text, lease_token uuid, lease_until timestamp with time zone, envelope jsonb, payload bytea, fingerprint bytea, dr_operation uuid, remaining_us bigint, delivery_us bigint, source_status text, attempt_id uuid)'),
 ('functions', NOT EXISTS(SELECT FROM pg_proc p
  WHERE p.pronamespace='rss_transactional_messaging'::regnamespace AND p.proname='append_outbox'
  AND p.oid IS DISTINCT FROM to_regprocedure('rss_transactional_messaging.append_outbox(bytea,jsonb)'))),
 ('functions', EXISTS(SELECT 1 FROM pg_proc p WHERE p.oid=to_regprocedure('rss_transactional_messaging.outbox_candidates(uuid,text,timestamptz,timestamptz,integer,boolean)')
   AND NOT p.prosecdef AND p.proowner=(SELECT oid FROM relay_role)
   AND p.proconfig IS NULL AND p.provolatile='s')),
 ('functions', NOT EXISTS (SELECT 1 FROM (VALUES
  ('rss_transactional_messaging.read_outbox_frame(bytea,integer,integer)','record'::regtype,true),
  ('rss_transactional_messaging.decode_outbox_message(bytea)','record'::regtype,true)) f(signature,result,retset)
  LEFT JOIN pg_proc p ON p.oid=to_regprocedure(f.signature)
  WHERE p.oid IS NULL OR p.prorettype<>f.result OR p.proretset<>f.retset OR p.provolatile<>'i' OR p.prosecdef
   OR p.proowner<>(SELECT oid FROM relay_role)
   OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp'])),
 ('columns', (NOT EXISTS (SELECT 1 FROM columns expected LEFT JOIN pg_attribute actual
    ON actual.attrelid = to_regclass('rss_transactional_messaging.' || expected.relation)
      AND actual.attname = expected.name AND actual.attnum > 0 AND NOT actual.attisdropped
    WHERE actual.attname IS NULL OR format_type(actual.atttypid, actual.atttypmod) <> expected.type
      OR (NOT actual.attnotnull) <> expected.nullable))),
 ('constraints', (NOT EXISTS (SELECT 1 FROM (VALUES
    ('inbox', ARRAY['tenant_id','message_id','consumer_group']::name[]),
    ('outbox', ARRAY['tenant_id','message_id']::name[])) expected(relation, columns)
    WHERE NOT EXISTS (SELECT 1 FROM pg_index i
      WHERE i.indrelid = to_regclass('rss_transactional_messaging.' || expected.relation)
        AND i.indisunique AND i.indisvalid AND i.indpred IS NULL
        AND (SELECT array_agg(a.attname ORDER BY key.ord)
          FROM unnest(i.indkey) WITH ORDINALITY key(attnum, ord)
          JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = key.attnum) = expected.columns)))),
 ('rls_policy', NOT EXISTS (SELECT FROM expected_policies e JOIN pg_class c ON c.oid=e.relation
    WHERE NOT c.relrowsecurity OR NOT c.relforcerowsecurity)),
 ('functions', NOT EXISTS(SELECT 1 FROM write_functions f LEFT JOIN pg_proc p ON p.oid=to_regprocedure(f.signature)
  WHERE p.oid IS NULL OR p.prorettype<>f.result OR p.proretset OR p.provolatile<>'v' OR NOT p.prosecdef OR p.proowner<>(SELECT oid FROM relay_role)
   OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp'])),
 ('constraints', EXISTS(SELECT 1 FROM pg_index i WHERE i.indexrelid=to_regclass('rss_transactional_messaging.outbox_partition')
  AND i.indrelid='rss_transactional_messaging.outbox'::regclass AND i.indisunique AND i.indisvalid AND i.indisready
  AND pg_get_expr(i.indpred,i.indrelid)='(partition_key IS NOT NULL)'
  AND (SELECT array_agg(a.attname ORDER BY k.ord) FROM unnest(i.indkey) WITH ORDINALITY k(num,ord)
   JOIN pg_attribute a ON a.attrelid=i.indrelid AND a.attnum=k.num)=ARRAY['tenant_id','domain','partition_key','partition_seq']::name[])),
 ('columns', (SELECT count(*)=4 FROM pg_attribute a WHERE a.attrelid IN ('rss_transactional_messaging.outbox_partitions'::regclass,'rss_transactional_messaging.outbox'::regclass)
  AND a.attname IN ('domain','partition_key') AND a.attcollation='pg_catalog."C"'::regcollation)),
 ('rls_policy', (NOT EXISTS (SELECT 1 FROM expected_policies e FULL JOIN actual_policies p ON p.polrelid = e.relation AND p.polname = e.name
    WHERE e.name IS NULL OR p.oid IS NULL OR p.polpermissive IS DISTINCT FROM e.permissive OR p.polcmd <> '*'
      OR p.polroles IS DISTINCT FROM e.roles
      OR pg_get_expr(p.polqual, p.polrelid) IS DISTINCT FROM e.predicate
      OR pg_get_expr(p.polwithcheck, p.polrelid) IS DISTINCT FROM e.predicate))),
 ('functions', (NOT EXISTS (SELECT 1 FROM functions f LEFT JOIN pg_proc p ON p.oid = to_regprocedure(f.signature)
    WHERE p.oid IS NULL OR NOT p.prosecdef OR p.proowner <> (SELECT oid FROM relay_role)
      OR p.proconfig IS DISTINCT FROM ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp']))),
 ('constraints', NOT EXISTS (SELECT 1 FROM expected_constraints e LEFT JOIN pg_constraint c
 ON c.conrelid=to_regclass('rss_transactional_messaging.' || e.relation) AND c.conname=e.name
 WHERE c.oid IS NULL OR NOT c.convalidated OR c.condeferrable
 OR pg_get_constraintdef(c.oid) IS DISTINCT FROM e.definition)),
 ('defaults', NOT EXISTS (SELECT 1 FROM expected_defaults e
 LEFT JOIN pg_attribute a ON a.attrelid=to_regclass('rss_transactional_messaging.' || e.relation) AND a.attname=e.name
 LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
 WHERE pg_get_expr(d.adbin,d.adrelid) IS DISTINCT FROM e.expression)
 AND EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='rss_transactional_messaging.outbox'::regclass
 AND attname='seq' AND attidentity='a'))
)
SELECT reason FROM checks WHERE NOT COALESCE(valid,false) ORDER BY reason LIMIT 1

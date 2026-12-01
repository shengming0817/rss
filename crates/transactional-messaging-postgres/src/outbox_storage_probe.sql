-- Bodies come from the single installation artifact, not a second SQL implementation.
SELECT EXISTS(SELECT FROM pg_proc p
 WHERE p.oid=to_regprocedure('rss_transactional_messaging.local_projection_dr_status(uuid,bigint,uuid)')
  AND pg_get_function_result(p.oid)='TABLE(status text, fingerprint bytea, block_reason text, projected_group text, attempt_id uuid, settlement_disposition text)'
  AND p.prosrc=$1::text AND p.prosecdef AND p.provolatile='s'
  AND p.prorettype='record'::regtype AND p.proretset AND p.proowner='rss_tmsg_relay'::regrole
  AND p.prolang=(SELECT oid FROM pg_language WHERE lanname='sql')
  AND p.proconfig=ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp'])
 AND NOT EXISTS(SELECT FROM (VALUES
  ('rss_transactional_messaging.outbox_candidates(uuid,text,timestamptz,timestamptz,integer,boolean)',$2::text,false,'s','sql',NULL::text[]),
  ('rss_transactional_messaging.reclaim_published_bodies(bigint,bigint,integer,bigint)',$5::text,true,'v','plpgsql',ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp']),
 ('rss_transactional_messaging.next_outbox_wakeup(uuid,text)',$7::text,true,'v','plpgsql',ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp']),
 ('rss_transactional_messaging.outbox_claim_window(uuid,text,timestamptz,bigint,integer,timestamptz,integer,boolean)',$4::text,false,'s','sql',NULL::text[]),
 ('rss_transactional_messaging.claim_outbox(uuid,text,integer,integer,bigint)',$3::text,true,'v','plpgsql',ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp'])
 ) f(signature,body,definer,volatility,language,config)
 LEFT JOIN pg_proc p ON p.oid=to_regprocedure(f.signature)
 WHERE p.oid IS NULL OR p.prosrc IS DISTINCT FROM f.body OR p.prosecdef<>f.definer
  OR p.provolatile::text<>f.volatility OR p.prolang<>(SELECT oid FROM pg_language WHERE lanname=f.language)
  OR p.proconfig IS DISTINCT FROM f.config OR p.proowner<>'rss_tmsg_relay'::regrole
  OR p.prorettype<>'record'::regtype OR NOT p.proretset)

 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('rss_transactional_messaging.outbox_source_intact(rss_transactional_messaging.outbox)')
  AND p.prosrc=$6::text AND p.proowner='rss_tmsg_relay'::regrole AND NOT p.prosecdef
  AND p.prorettype='boolean'::regtype AND NOT p.proretset AND p.provolatile='s'
  AND p.proconfig=ARRAY['search_path=pg_catalog, rss_transactional_messaging, pg_temp'])
 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('rss_transactional_messaging.guard_execution()') AND p.prosrc=$8::text)
 AND EXISTS(SELECT FROM pg_proc p WHERE p.oid=to_regprocedure('rss_transactional_messaging.append_outbox(bytea,jsonb)') AND p.prosrc=$9::text)
 AND EXISTS(SELECT FROM pg_class c JOIN pg_policy p ON p.polrelid=c.oid
  WHERE c.oid=to_regclass('rss_transactional_messaging.outbox_scan') AND c.relkind='r' AND c.relrowsecurity AND c.relforcerowsecurity
   AND (SELECT count(*) FROM pg_policy all_p WHERE all_p.polrelid=c.oid)=1
   AND p.polname='scan_tenant' AND p.polcmd='*' AND p.polpermissive AND p.polroles=ARRAY[0]::oid[]
   AND pg_get_expr(p.polqual,c.oid)=$p$(tenant_id = (NULLIF(current_setting('rss.tenant_id'::text, true), ''::text))::uuid)$p$
   AND pg_get_expr(p.polwithcheck,c.oid)=$p$(tenant_id = (NULLIF(current_setting('rss.tenant_id'::text, true), ''::text))::uuid)$p$)
 AND EXISTS(SELECT FROM pg_constraint c JOIN pg_index i ON i.indexrelid=c.conindid
  WHERE c.conrelid=to_regclass('rss_transactional_messaging.outbox_scan') AND c.contype='p' AND c.conname='outbox_scan_pkey'
   AND NOT c.condeferrable AND c.convalidated AND i.indisvalid AND i.indisready
   AND pg_get_constraintdef(c.oid)='PRIMARY KEY (tenant_id, domain, original_only)')
 AND EXISTS(SELECT FROM pg_constraint WHERE conrelid=to_regclass('rss_transactional_messaging.outbox_scan')
  AND contype='c' AND convalidated AND pg_get_constraintdef(oid)='CHECK (((lane >= 0) AND (lane <= 3)))')
 AND (SELECT count(*) FROM pg_attribute WHERE attrelid=to_regclass('rss_transactional_messaging.outbox_scan') AND attnum>0 AND NOT attisdropped)=9
 AND NOT EXISTS(SELECT FROM (VALUES ('tenant_id','uuid'),('domain','text'),('original_only','boolean'),('epoch','bigint'),('lineage','bytea'),('through_at','timestamp with time zone'),
  ('eligible_at','timestamp with time zone'),('source_seq','bigint'),('lane','integer')) e(name,type)
  LEFT JOIN pg_attribute a ON a.attrelid=to_regclass('rss_transactional_messaging.outbox_scan') AND a.attname=e.name AND NOT a.attisdropped
  WHERE a.attnum IS NULL OR NOT a.attnotnull OR format_type(a.atttypid,a.atttypmod)<>e.type
   OR (e.name='domain' AND a.attcollation<>'"C"'::regcollation))

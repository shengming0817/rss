-- A single stream lock protects the receipt and all sample identity classifications.
CREATE FUNCTION rss_timeseries.admit_batch(
 t uuid, n text, s text, g text, batch_key text, batch_digest bytea,
 payloads bytea[], sample_digests bytea[], series_digests bytea[], definitions bytea[], definition_digests bytea[], horizon bigint
) RETURNS TABLE(replay boolean, received_at bigint, new_samples integer, replayed_samples integer, replay_until bigint, suspect_raw bytea, suspect_digest bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,rss_timeseries AS $$
DECLARE
 receipt rss_timeseries.batches;
 total integer := cardinality(payloads);
 added integer;
 failure text;
 received bigint;
BEGIN
 PERFORM rss_timeseries.lock_stream(t,n,s,g);
 SELECT b.* INTO receipt FROM rss_timeseries.batches b
 WHERE (b.tenant_id,b.namespace,b.source,b.generation,b.batch_id)=(t,n,s,g,batch_key);
 IF FOUND THEN
  IF receipt.digest IS DISTINCT FROM batch_digest THEN RAISE EXCEPTION USING ERRCODE='TS001',MESSAGE='batch conflict'; END IF;
  IF receipt.expired THEN RAISE EXCEPTION USING ERRCODE='TS004',MESSAGE='receipt expired'; END IF;
  replay := true;
 ELSE
  IF EXISTS(SELECT FROM rss_timeseries.streams WHERE (tenant_id,namespace,source,generation)=(t,n,s,g) AND closed)
  THEN RAISE EXCEPTION USING ERRCODE='TS004',MESSAGE='stream closed'; END IF;
  IF total IS NULL OR total NOT BETWEEN 1 AND 4096 OR cardinality(sample_digests) IS DISTINCT FROM total
     OR cardinality(series_digests) IS DISTINCT FROM total OR definitions IS NULL OR cardinality(definitions) NOT BETWEEN 1 AND total
     OR cardinality(definition_digests) IS DISTINCT FROM cardinality(definitions)
  THEN RAISE EXCEPTION USING ERRCODE='TS002',MESSAGE='invalid batch arrays'; END IF;

  WITH RECURSIVE decoded AS MATERIALIZED (
   SELECT u.*, convert_from(raw,'UTF8')::jsonb AS j
   FROM unnest(payloads,sample_digests,series_digests) WITH ORDINALITY AS u(raw,digest,series_hash,ord)
  ), input AS MATERIALIZED (
   SELECT x.*, j->>'id' AS id, (j->>'observedAt')::bigint AS at_time,
          j#>>'{series,definition,key}' AS key, (j#>>'{series,definition,version}')::numeric AS version
   FROM decoded x
  ), expected AS MATERIALIZED (
   SELECT j->>'key' AS key,(j->>'version')::numeric AS version,j AS definition,raw,digest
   FROM unnest(definitions,definition_digests) e(raw,digest)
   CROSS JOIN LATERAL (SELECT convert_from(raw,'UTF8')::jsonb AS j) snapshot
  ), locked AS MATERIALIZED (
   SELECT d.key,d.version,d.digest,d.raw,d.retired
   FROM rss_timeseries.definitions d JOIN expected e USING(key,version)
   WHERE d.tenant_id=t AND d.namespace=n ORDER BY d.key,d.version FOR SHARE OF d
  ), definition_check AS (
   -- Registration persists the canonical typed encoding and its digest. A different digest
   -- needs independent typed validation before the adapter can report a caller conflict.
   SELECT e.key,e.version,d.raw,d.digest,CASE
    WHEN d.key IS NULL THEN 'TS002'
    WHEN d.digest IS DISTINCT FROM e.digest THEN 'TS006'
    WHEN d.raw IS DISTINCT FROM e.raw THEN 'TS005'
   END AS error_code
   FROM expected e LEFT JOIN locked d USING(key,version)
  ), bad_definition AS MATERIALIZED (
   SELECT * FROM definition_check WHERE error_code IS NOT NULL ORDER BY key COLLATE "C",version LIMIT 1
  ), admission_time AS MATERIALIZED (
   -- Start the replay horizon after all definition lock waits, including retirement races.
   SELECT floor(extract(epoch FROM clock_timestamp())*1000000)::bigint AS micros
   FROM locked HAVING count(*)>0
  ), classified AS MATERIALIZED (
   SELECT x.*, old.sample_id IS NULL AS fresh,
    CASE
     WHEN (j#>>'{stream,scope,tenant}')::uuid IS DISTINCT FROM t
       OR j#>>'{stream,scope,namespace}' IS DISTINCT FROM n OR j#>>'{stream,source}' IS DISTINCT FROM s
       OR j#>>'{stream,generation}' IS DISTINCT FROM g THEN '42501'
     WHEN old.sample_id IS NOT NULL THEN CASE WHEN old.digest IS DISTINCT FROM x.digest THEN 'TS001' END
     WHEN EXISTS(SELECT FROM rss_timeseries.fences f WHERE f.tenant_id=t AND f.namespace=n
                 AND f.lo<=at_time AND f.hi>at_time AND rss_timeseries.matches(f.selection,j)) THEN 'TS004'
     WHEN e.definition IS DISTINCT FROM j#>'{series,definition}' THEN 'TS002'
     WHEN d.retired THEN 'TS003'
    END AS error_code
   FROM input x LEFT JOIN expected e USING(key,version) LEFT JOIN locked d USING(key,version)
   LEFT JOIN rss_timeseries.sample_identities old
    ON (old.tenant_id,old.namespace,old.source,old.generation,old.sample_id)=(t,n,s,g,x.id)
  ), rejected AS MATERIALIZED (
   SELECT coalesce(
    (SELECT error_code FROM bad_definition),
    (SELECT error_code FROM classified WHERE error_code IS NOT NULL ORDER BY ord LIMIT 1)
   ) AS error_code
  ), admitted AS MATERIALIZED (
   SELECT * FROM classified WHERE fresh AND (SELECT error_code FROM rejected) IS NULL
  ), identities AS (
   INSERT INTO rss_timeseries.sample_identities(tenant_id,namespace,source,generation,sample_id,digest,observed_at,received_at)
   SELECT t,n,s,g,id,digest,at_time,(SELECT micros FROM admission_time) FROM admitted RETURNING sample_id
  ), samples AS (
   INSERT INTO rss_timeseries.samples(tenant_id,namespace,source,generation,sample_id,observed_at,sequence,series_digest,key,version,subject,resource,raw,received_at)
   SELECT t,n,s,g,id,at_time,(j->>'sequence')::numeric,series_hash,key,version,j#>>'{series,subject}',j#>>'{series,resource}',raw,(SELECT micros FROM admission_time)
   FROM admitted JOIN identities ON sample_id=id RETURNING sample_id
  ), levels(series_hash,bits) AS (
   -- Seek only occupied tree levels in this stream's clean summaries (0..63).
   SELECT DISTINCT series_hash,-1 FROM admitted
   UNION ALL
   SELECT l.series_hash,child.split_bits FROM levels l CROSS JOIN LATERAL (
    SELECT m.split_bits FROM ONLY rss_timeseries.summaries m
    WHERE (m.tenant_id,m.namespace,m.source,m.generation,m.series_digest)=(t,n,s,g,l.series_hash)
      AND NOT m.dirty AND m.split_bits>l.bits ORDER BY m.split_bits LIMIT 1
   ) child
  ), probes AS MATERIALIZED (
   -- Within a cell every stored interval crosses the midpoint. The nearest
   -- changed point on each side therefore represents all changes on that side.
   SELECT l.series_hash,l.bits,x.at_time >> l.bits AS cell,
    max(x.at_time) FILTER (WHERE side.is_left) AS left_at,
    min(x.at_time) FILTER (WHERE NOT side.is_left) AS right_at
   FROM levels l JOIN admitted x ON x.series_hash=l.series_hash
   CROSS JOIN LATERAL (SELECT l.bits=0 OR ((x.at_time >> greatest(l.bits-1,0)) & 1)=0 AS is_left) side
   WHERE l.bits>=0 GROUP BY l.series_hash,l.bits,(x.at_time >> l.bits)
  ), dirtied AS (
   UPDATE ONLY rss_timeseries.summaries target SET dirty=true
   FROM probes p CROSS JOIN LATERAL (
    -- Scalar endpoint comparisons can enter a B-tree scan under FORCE RLS.
    SELECT m.ctid FROM ONLY rss_timeseries.summaries m
    WHERE (m.tenant_id,m.namespace,m.source,m.generation,m.series_digest,m.split_bits)=(t,n,s,g,p.series_hash,p.bits)
      AND NOT m.dirty AND m.impact_lo BETWEEN (p.cell << p.bits) AND p.left_at
    UNION ALL
    SELECT m.ctid FROM ONLY rss_timeseries.summaries m
    WHERE (m.tenant_id,m.namespace,m.source,m.generation,m.series_digest,m.split_bits)=(t,n,s,g,p.series_hash,p.bits)
      AND NOT m.dirty AND m.hi>p.right_at
      AND m.hi<=CASE WHEN p.cell=(9223372036854775807 >> p.bits) THEN 9223372036854775807
                     ELSE (p.cell+1) << p.bits END
   ) candidates WHERE target.ctid=candidates.ctid
  )
  SELECT r.error_code,(SELECT count(*) FROM samples),(SELECT micros FROM admission_time),b.raw,b.digest
  INTO failure,added,received,suspect_raw,suspect_digest FROM rejected r LEFT JOIN bad_definition b ON true;
  IF failure='TS006' THEN RETURN NEXT; RETURN; END IF;
  IF failure IS NOT NULL THEN RAISE EXCEPTION USING ERRCODE=failure,MESSAGE='batch admission failed'; END IF;
  IF added>0 THEN UPDATE rss_timeseries.streams SET revision=revision+1 WHERE (tenant_id,namespace,source,generation)=(t,n,s,g); END IF;
  INSERT INTO rss_timeseries.batches VALUES(t,n,s,g,batch_key,batch_digest,received,added,total-added,received+horizon,false)
  RETURNING * INTO receipt;
  replay := false;
 END IF;
 RETURN QUERY SELECT replay,receipt.received_at,receipt.new_samples,receipt.replayed_samples,receipt.replay_until,NULL::bytea,NULL::bytea;
END $$;

-- Install after scoped.sql and Ledger V2. Provision pgcrypto in rss_audit_crypto.
-- The Audit owner needs Ledger USAGE, SELECT on entries and EXECUTE on both Ledger functions.
CREATE FUNCTION rss_audit_writer.body_digest(id text, prev bytea, b bytea, salt bytea)
RETURNS bytea LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $fn$
    SELECT sha256(convert_to('rss.ledger.body','UTF8')||decode('00','hex')||salt
        ||int4send(octet_length(convert_to(id,'UTF8')))||convert_to(id,'UTF8')
        ||prev||int8send(length(b)::bigint)||b)
$fn$;

CREATE FUNCTION rss_audit_writer.ledger_head(t uuid, scope uuid,
    OUT seq bigint, OUT tag bytea, OUT digest bytea, OUT xid text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE g rss_audit_writer.grants := rss_audit_writer.authority(t,scope,true); h rss_ledger.heads;
BEGIN
    h := rss_ledger.prepare_append(t,'rss.audit.v1',g.key_id,2::smallint);
    seq := h.seq;
    tag := h.tag;
    xid := pg_current_xact_id()::text;
    IF EXISTS(SELECT FROM rss_ledger.entries e WHERE e.tenant_id=t AND e.chain_id='rss.audit.v1'
              AND e.seq>coalesce(h.seq,-1)) THEN
        RAISE EXCEPTION 'inconsistent ledger head' USING ERRCODE='PA002';
    END IF;
    IF seq IS NOT NULL THEN
        SELECT rss_audit_writer.body_digest(e.record_id,e.previous_tag,e.payload,e.salt) INTO digest
        FROM rss_ledger.entries e WHERE e.tenant_id=t AND e.chain_id='rss.audit.v1' AND e.seq=h.seq
          AND e.tag=h.tag AND e.key_id=g.key_id AND e.encoding_version=2;
        IF NOT FOUND THEN RAISE EXCEPTION 'missing ledger head entry' USING ERRCODE='PA002'; END IF;
    END IF;
END $fn$;

CREATE FUNCTION rss_audit_writer.ledger_receipt(t uuid, scope uuid, b bytea)
RETURNS TABLE(pos bigint, seq bigint, tag bytea, digest bytea)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE g rss_audit_writer.grants := rss_audit_writer.authority(t,scope,true); fact record; stored rss_audit.records;
BEGIN
    SELECT * INTO fact FROM rss_audit_writer.inspect(b,t,g);
    SELECT r.* INTO stored FROM rss_audit.records r WHERE r.tenant_id=t AND r.source_id=g.source_id
       AND r.event_id=fact.event_id AND r.writer_scope=scope AND r.canonical=b AND r.recorded_at=fact.recorded;
    IF NOT FOUND THEN RETURN; END IF;
    RETURN QUERY SELECT stored.position,e.seq,e.tag,rss_audit_writer.body_digest(e.record_id,e.previous_tag,e.payload,e.salt)
        FROM rss_ledger.entries e WHERE e.tenant_id=t AND e.chain_id='rss.audit.v1'
            AND e.seq=stored.ledger_sequence AND e.record_id='v1:'||g.source_id||':'||fact.event_id
            AND e.key_id=g.key_id AND e.encoding_version=2 AND e.payload=b;
    IF NOT FOUND THEN RAISE EXCEPTION 'invalid ledger receipt' USING ERRCODE='PA002'; END IF;
END $fn$;

CREATE FUNCTION rss_audit_writer.ledger_append(t uuid, scope uuid, b bytea, salt bytea, tag bytea, proof bytea)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE g rss_audit_writer.grants := rss_audit_writer.authority(t,scope,true); fact record; h record;
    n bigint; id text; digest bytea; expected bytea; pos bigint; difference integer := 0;
BEGIN
    SELECT * INTO fact FROM rss_audit_writer.inspect(b,t,g);
    SELECT * INTO h FROM rss_audit_writer.ledger_head(t,scope);
    n := coalesce(h.seq,-1)+1;
    id := 'v1:'||g.source_id||':'||fact.event_id;
    digest := rss_audit_writer.body_digest(id,h.tag,b,salt);
    expected := rss_audit_crypto.hmac(convert_to('rss.audit.write','UTF8')||decode('00','hex')
        ||uuid_send(scope)||uuid_send(t)||int8send(n)||convert_to(h.xid,'UTF8')||decode('00','hex')
        ||digest||tag,g.write_key,'sha256');
    IF octet_length(salt) IS DISTINCT FROM 32 OR octet_length(tag) IS DISTINCT FROM 32
        OR octet_length(proof) IS DISTINCT FROM 32 OR expected IS NULL THEN
        RAISE EXCEPTION 'ledger write authorization failed' USING ERRCODE='PA001';
    END IF;
    FOR i IN 0..31 LOOP
        difference := difference | (get_byte(expected,i) # get_byte(proof,i));
    END LOOP;
    IF difference<>0 THEN RAISE EXCEPTION 'ledger write authorization failed' USING ERRCODE='PA001'; END IF;
    INSERT INTO rss_audit.records(tenant_id,source_id,event_id,position,recorded_at,canonical,ledger_sequence,writer_scope)
    VALUES(t,g.source_id,fact.event_id,nextval('rss_audit.positions'),fact.recorded,b,n,scope)
    ON CONFLICT ON CONSTRAINT records_pkey DO NOTHING RETURNING position INTO pos;
    IF NOT FOUND THEN RAISE EXCEPTION 'audit identity conflict' USING ERRCODE='PA003'; END IF;
    PERFORM rss_ledger.insert_entries(t,'rss.audit.v1',g.key_id,2::smallint,ARRAY[id],ARRAY[n],ARRAY[h.tag],ARRAY[tag],ARRAY[b],ARRAY[salt]);
    RETURN pos;
END $fn$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rss_audit_writer FROM PUBLIC;

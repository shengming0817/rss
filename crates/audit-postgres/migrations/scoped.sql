-- Install in the Audit owner's transaction. Only the product installer populates grants.
DO $encoding$ BEGIN
    IF current_setting('server_encoding')<>'UTF8' THEN
        RAISE EXCEPTION 'source-scoped Audit requires UTF8' USING ERRCODE='PA002';
    END IF;
END $encoding$;
CREATE SCHEMA rss_audit_writer;
REVOKE ALL ON SCHEMA rss_audit_writer FROM PUBLIC;
CREATE TABLE rss_audit_writer.grants (
    scope_id uuid PRIMARY KEY,
    login regrole NOT NULL UNIQUE,
    source_id text COLLATE "C" NOT NULL,
    contract_id text COLLATE "C" NOT NULL,
    major bigint NOT NULL CHECK (major BETWEEN 1 AND 4294967295),
    schema_digest text COLLATE "C" NOT NULL,
    action text COLLATE "C" NOT NULL,
    key_id text,
    write_key bytea,
    CHECK ((key_id IS NULL) = (write_key IS NULL)),
    CHECK (octet_length(write_key) = 32)
);

CREATE FUNCTION rss_audit_writer.authority(t uuid, scope uuid, ledger boolean)
RETURNS rss_audit_writer.grants LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE g rss_audit_writer.grants;
BEGIN
    SELECT * INTO g FROM rss_audit_writer.grants
    WHERE scope_id=scope AND login=(SELECT oid FROM pg_roles WHERE rolname=session_user) AND (key_id IS NOT NULL)=ledger
      AND login=(SELECT usesysid FROM pg_stat_activity WHERE pid=pg_backend_pid());
    IF NOT FOUND OR t IS NULL OR t='00000000-0000-0000-0000-000000000000'::uuid OR t IS DISTINCT FROM nullif(current_setting('rss.tenant_id',true),'')::uuid
       OR current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'audit scope mismatch' USING ERRCODE='PA001';
    END IF;
    RETURN g;
END $fn$;

-- Consume a V1 length-prefixed field at a zero-based offset. Reject truncation before casting.
CREATE FUNCTION rss_audit_writer.field(b bytea, INOUT off integer, cap integer, OUT value bytea)
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE n integer;
BEGIN
    IF off + 4 > length(b) THEN RAISE EXCEPTION 'short audit field' USING ERRCODE='PA001'; END IF;
    n := ('x'||encode(substr(b,off+1,4),'hex'))::bit(32)::integer;
    IF n NOT BETWEEN 0 AND cap OR n > length(b)-off-4 THEN
        RAISE EXCEPTION 'invalid audit field' USING ERRCODE='PA001';
    END IF;
    value := substr(b,off+5,n);
    off := off+4+n;
END $fn$;

-- Extract routing only from fully checked V1 bytes. Never accept a parallel claimed event or timestamp.
CREATE FUNCTION rss_audit_writer.inspect(b bytea, t uuid, g rss_audit_writer.grants,
    OUT event_id text, OUT recorded bigint)
LANGUAGE plpgsql IMMUTABLE SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE off integer := 35; raw bytea; v text; present integer;
BEGIN
    IF b IS NULL OR length(b)>131072 OR substr(b,1,35) IS DISTINCT FROM
       convert_to('rss.audit.record','UTF8')||decode('000001','hex')||uuid_send(t) THEN
        RAISE EXCEPTION 'invalid audit envelope' USING ERRCODE='PA001';
    END IF;
    FOR i IN 1..9 LOOP
        IF i=4 THEN
            IF substr(b,off+1,4) <> substr(int8send(g.major),5,4) THEN
                RAISE EXCEPTION 'audit contract mismatch' USING ERRCODE='PA001';
            END IF;
            off := off+4;
        END IF;
        SELECT f.off,f.value INTO off,raw FROM rss_audit_writer.field(b,off,CASE WHEN i IN (6,9) THEN 512 ELSE 255 END) f;
        v := convert_from(raw,'UTF8');
        IF v='' OR (CASE i
            WHEN 1 THEN v COLLATE "C" <> g.source_id
            WHEN 2 THEN v COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._-]*$'
            WHEN 3 THEN v COLLATE "C" <> g.contract_id
            WHEN 4 THEN v COLLATE "C" <> g.schema_digest
            WHEN 5 THEN v COLLATE "C" !~ '^[a-z0-9][a-z0-9._-]*$'
            WHEN 7 THEN v COLLATE "C" <> g.action
            WHEN 8 THEN v COLLATE "C" !~ '^[a-z0-9][a-z0-9._-]*$'
            ELSE v COLLATE "C" ~ U&'[\0001-\001F\007F-\009F]' END) THEN
            RAISE EXCEPTION 'audit fact mismatch' USING ERRCODE='PA001';
        END IF;
        IF i=2 THEN event_id := v; END IF;
    END LOOP;
    IF off+17 > length(b) OR get_byte(b,off) NOT BETWEEN 1 AND 4 OR get_byte(b,off+1)>=128 OR get_byte(b,off+9)>=128 THEN
        RAISE EXCEPTION 'invalid audit facts' USING ERRCODE='PA001';
    END IF;
    recorded := ('x'||encode(substr(b,off+10,8),'hex'))::bit(64)::bigint;
    off := off+17;
    FOR i IN 1..3 LOOP
        present := get_byte(b,off);
        off := off+1;
        IF present=1 THEN
            SELECT f.off,f.value INTO off,raw FROM rss_audit_writer.field(b,off,CASE WHEN i=2 THEN 128 ELSE 255 END) f;
            v := convert_from(raw,'UTF8');
            IF v COLLATE "C" !~ '^[A-Za-z0-9._-]+$' OR (i=3 AND v COLLATE "C" !~ '^[A-Za-z0-9]') THEN
                RAISE EXCEPTION 'invalid audit coordinate' USING ERRCODE='PA001';
            END IF;
        ELSIF present<>0 THEN RAISE EXCEPTION 'invalid audit coordinate' USING ERRCODE='PA001';
        END IF;
    END LOOP;
    SELECT f.off INTO off FROM rss_audit_writer.field(b,off,131072) f;
    IF off<>length(b) THEN RAISE EXCEPTION 'trailing audit bytes' USING ERRCODE='PA001'; END IF;
END $fn$;

CREATE FUNCTION rss_audit_writer.profile(t uuid, scope uuid, ledger boolean)
RETURNS TABLE(source_id text, contract_id text, major bigint, schema_digest text, action text, key_id text, write_key_hash bytea)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
    SELECT g.source_id,g.contract_id,g.major,g.schema_digest,g.action,g.key_id,sha256(g.write_key)
    FROM rss_audit_writer.authority(t,scope,ledger) g
$fn$;

CREATE FUNCTION rss_audit_writer.plain_receipt(t uuid, scope uuid, b bytea)
RETURNS bigint LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE g rss_audit_writer.grants := rss_audit_writer.authority(t,scope,false); fact record;
BEGIN
    SELECT * INTO fact FROM rss_audit_writer.inspect(b,t,g);
    RETURN (SELECT r.position FROM rss_audit.records r WHERE r.tenant_id=t AND r.source_id=g.source_id
        AND r.event_id=fact.event_id AND r.writer_scope=scope AND r.ledger_sequence IS NULL
        AND r.recorded_at=fact.recorded AND r.canonical=b);
END $fn$;

CREATE FUNCTION rss_audit_writer.plain_append(t uuid, scope uuid, b bytea, OUT pos bigint, OUT inserted boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $fn$
DECLARE g rss_audit_writer.grants := rss_audit_writer.authority(t,scope,false); fact record;
BEGIN
    SELECT * INTO fact FROM rss_audit_writer.inspect(b,t,g);
    INSERT INTO rss_audit.records(tenant_id,source_id,event_id,position,recorded_at,canonical,writer_scope)
    VALUES(t,g.source_id,fact.event_id,nextval('rss_audit.positions'),fact.recorded,b,scope)
    ON CONFLICT ON CONSTRAINT records_pkey DO NOTHING RETURNING position INTO pos;
    inserted := FOUND;
    IF NOT inserted THEN
        -- Separate command observes a concurrent insert after the unique-index wait at READ COMMITTED.
        pos := rss_audit_writer.plain_receipt(t,scope,b);
        IF pos IS NULL THEN RAISE EXCEPTION 'audit identity conflict' USING ERRCODE='PA003'; END IF;
    END IF;
END $fn$;
REVOKE ALL ON ALL TABLES IN SCHEMA rss_audit_writer FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA rss_audit_writer FROM PUBLIC;

BEGIN;SET LOCAL search_path=identity_authority,public;
-- Bulk load identical fixture data. Keep constraints and indexes active. The directory
-- generation is immaterial until all fixture writes have committed.
CREATE TEMP TABLE dims ON COMMIT DROP AS SELECT 10000::int AS accounts,1::int AS sources,1::int AS history,16::int AS nodes,1::int AS members;
CREATE TEMP TABLE subjects ON COMMIT DROP AS
 SELECT tenant,n,md5('account'||n)::uuid AS id,CASE WHEN n%100=0 THEN 'rare' ELSE 'user' END||lpad(n::text,6,'0') AS label
 FROM dims,unnest(ARRAY['11111111-1111-4111-8111-111111111111'::uuid,'22222222-2222-4222-8222-222222222222'::uuid]) tenant
 CROSS JOIN LATERAL generate_series(1,CASE WHEN tenant='11111111-1111-4111-8111-111111111111' THEN accounts ELSE 100 END) n
 WHERE tenant<>'11111111-1111-4111-8111-111111111111'::uuid OR n>1; -- fixture already has the management account
INSERT INTO tenants SELECT DISTINCT tenant FROM subjects ON CONFLICT DO NOTHING;
INSERT INTO accounts(tenant_id,principal_id) SELECT tenant,id FROM subjects;
INSERT INTO memberships(tenant_id,principal_id) SELECT tenant,id FROM subjects;
INSERT INTO local_credentials SELECT tenant,id,label,('$argon2id$v=19$m=19456,t=2,p=1$'||repeat('A',22)||'$'||repeat('A',43)) FROM subjects WHERE n%7<>0;
INSERT INTO providers SELECT tenant,md5('provider'||p)::uuid,1,1,true,'{}',sha256('fixture'::bytea),1
 FROM (SELECT DISTINCT tenant FROM subjects) t,dims,LATERAL generate_series(1,sources) p;
CREATE TEMP TABLE links ON COMMIT DROP AS SELECT s.*,p,md5('provider'||p)::uuid AS provider,md5('external'||p||':'||n)::uuid AS ext
 FROM subjects s,dims,LATERAL generate_series(1,sources) p WHERE p<>1 OR n%4=0;
INSERT INTO external_identities SELECT tenant,ext,id,provider,'https://idp.example.test','oidc:'||n FROM links;
CREATE TEMP TABLE trees ON COMMIT DROP AS
 SELECT rare,jsonb_build_object('version',1,'sourceRevision','r1','nodes',
 (SELECT jsonb_agg(jsonb_build_object('id',i::text,'displayName',md5(i::text),'parentId',CASE WHEN i>1 THEN (i/2)::text END) ORDER BY i) FROM generate_series(1,nodes) i),
 'memberships',(SELECT jsonb_agg(i::text ORDER BY i) FROM generate_series(CASE WHEN rare THEN 1 ELSE nodes-members+1 END,CASE WHEN rare THEN members ELSE nodes END) i)) AS tree
 FROM dims,unnest(ARRAY[true,false]) rare;
INSERT INTO sessions(tenant_id,principal_id,facts_sequence,session_id,authentication_source,credential_kind,token_hash,auth_epoch,membership_epoch,issued_at,idle_timeout,absolute_timeout,idle_expires_at,absolute_expires_at,external_identity_id,source_provider_id,provider_epoch,auth_facts)
 SELECT tenant,id,h,md5(ext::text||':'||h)::uuid,'oidc','cookie',sha256(convert_to(ext::text||':'||h,'UTF8')),1,1,1700000000,3600,3600,1700003600,1700003600,ext,provider,1,
 jsonb_build_object('format_version',1,'provider_config_version',1,'department_snapshot',jsonb_build_object('status','available','observed_at',1700000000,'expires_at',4102444800,'snapshot',tree))
 FROM links,dims,LATERAL generate_series(1,history) h JOIN trees ON true WHERE trees.rare=(n%100=0);

COMMIT; ANALYZE;

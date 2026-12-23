-- C-3 private OTA relations. Resolve inside the configured store namespace.
CREATE TABLE IF NOT EXISTS terminal_ota_signers (
  environment TEXT NOT NULL CONSTRAINT terminal_ota_signers_ck_1 CHECK (environment IN ('fixture','release')), key_id TEXT NOT NULL,
  public_key BYTEA NOT NULL CONSTRAINT terminal_ota_signers_ck_3 CHECK (octet_length(public_key)=32), valid_from TIMESTAMPTZ NOT NULL,
  valid_until TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ, CONSTRAINT terminal_ota_signers_ck_7 CHECK (valid_from < valid_until),
  PRIMARY KEY (environment,key_id)
);
CREATE TABLE IF NOT EXISTS terminal_ota_profiles (
  profile_id UUID NOT NULL, revision BIGINT NOT NULL CONSTRAINT terminal_ota_profiles_ck_2 CHECK (revision > 0),
  platform TEXT NOT NULL CONSTRAINT terminal_ota_profiles_ck_3 CHECK (platform IN ('windows','linux','android','macos')),
  arch TEXT NOT NULL, model_code TEXT NOT NULL, hw_revision TEXT NOT NULL, adapter_code TEXT NOT NULL,
  native_recovery TEXT NOT NULL CONSTRAINT terminal_ota_profiles_ck_8 CHECK (native_recovery IN ('NONE','A_B','VENDOR_NATIVE')),
  required_free_bytes BIGINT NOT NULL CONSTRAINT terminal_ota_profiles_ck_9 CHECK (required_free_bytes > 0), requires_external_power BOOLEAN NOT NULL, requires_reboot BOOLEAN NOT NULL DEFAULT false,
  min_release_seq BIGINT NOT NULL CONSTRAINT terminal_ota_profiles_ck_12 CHECK (min_release_seq > 0),
  policy_digest BYTEA NOT NULL CONSTRAINT terminal_ota_profiles_ck_13 CHECK (octet_length(policy_digest)=32), PRIMARY KEY (profile_id,revision)
);
CREATE TABLE IF NOT EXISTS terminal_ota_artifacts (
  file_id UUID PRIMARY KEY REFERENCES files(file_id) ON DELETE RESTRICT, environment TEXT NOT NULL, key_id TEXT NOT NULL,
  profile_id UUID NOT NULL, profile_revision BIGINT NOT NULL, manifest BYTEA NOT NULL CONSTRAINT terminal_ota_artifacts_ck_6 CHECK (octet_length(manifest) BETWEEN 1 AND 65536),
  manifest_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_artifacts_ck_7 CHECK (octet_length(manifest_sha256)=32), signature BYTEA NOT NULL CONSTRAINT terminal_ota_artifacts_ck_8 CHECK (octet_length(signature)=64),
  blob_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_artifacts_ck_9 CHECK (octet_length(blob_sha256)=32), size_bytes BIGINT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_10 CHECK (size_bytes > 0),
  object_id UUID NOT NULL UNIQUE, category TEXT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_12 CHECK (category IN ('os','firmware')),
  release_seq BIGINT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_13 CHECK (release_seq > 0), target_version TEXT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_14 CHECK (target_version <> ''),
  verifier_revision BIGINT NOT NULL CONSTRAINT terminal_ota_artifacts_ck_15 CHECK (verifier_revision > 0), row_version BIGINT NOT NULL DEFAULT 1 CONSTRAINT terminal_ota_artifacts_ck_16 CHECK (row_version > 0),
  created_at TIMESTAMPTZ NOT NULL, revoked_at TIMESTAMPTZ,
  UNIQUE (environment,manifest_sha256), FOREIGN KEY (environment,key_id) REFERENCES terminal_ota_signers,
  FOREIGN KEY (profile_id,profile_revision) REFERENCES terminal_ota_profiles
);
CREATE TABLE IF NOT EXISTS terminal_ota_jobs (
  job_id UUID PRIMARY KEY, file_id UUID NOT NULL REFERENCES terminal_ota_artifacts,
  created_by VARCHAR(50) NOT NULL CONSTRAINT terminal_ota_jobs_ck_3 CHECK (created_by <> ''), created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
  row_version BIGINT NOT NULL CONSTRAINT terminal_ota_jobs_ck_5 CHECK (row_version > 0), window_rev BIGINT NOT NULL CONSTRAINT terminal_ota_jobs_ck_6 CHECK (window_rev > 0),
  window_start TIMESTAMPTZ NOT NULL, window_end TIMESTAMPTZ NOT NULL, iana_zone TEXT NOT NULL CONSTRAINT terminal_ota_jobs_ck_9 CHECK (iana_zone <> ''),
  target_set_digest BYTEA NOT NULL CONSTRAINT terminal_ota_jobs_ck_10 CHECK (octet_length(target_set_digest)=32),
  batch_size INTEGER NOT NULL CONSTRAINT terminal_ota_jobs_ck_11 CHECK (batch_size BETWEEN 1 AND 5), CONSTRAINT terminal_ota_jobs_ck_12 CHECK (window_start < window_end),
  status TEXT NOT NULL CONSTRAINT terminal_ota_jobs_ck_13 CHECK (status IN ('DRAFT','APPROVED_FOR_STAGE','ACTIVE','STOPPED','CANCELLED','EXPIRED','FINISHED'))
);
CREATE INDEX IF NOT EXISTS terminal_ota_jobs_created_idx ON terminal_ota_jobs(created_at DESC,job_id DESC);
CREATE TABLE IF NOT EXISTS terminal_ota_targets (
  job_id UUID NOT NULL REFERENCES terminal_ota_jobs, device_id VARCHAR(100) NOT NULL,
  enrollment_id BIGINT NOT NULL CONSTRAINT terminal_ota_targets_ck_3 CHECK (enrollment_id > 0), enrollment_approved_at TIMESTAMPTZ NOT NULL,
  enrollment_token_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_targets_ck_5 CHECK (octet_length(enrollment_token_sha256)=32),
  target_order INTEGER NOT NULL CONSTRAINT terminal_ota_targets_ck_6 CHECK (target_order > 0),
  target_binding_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_targets_ck_7 CHECK (octet_length(target_binding_sha256)=32), is_canary BOOLEAN NOT NULL,
  removed_at TIMESTAMPTZ, PRIMARY KEY (job_id,device_id), UNIQUE (job_id,target_order)
);
CREATE TABLE IF NOT EXISTS terminal_ota_approvals (
  approval_id UUID PRIMARY KEY, job_id UUID NOT NULL REFERENCES terminal_ota_jobs, target_selector TEXT NOT NULL,
  phase TEXT NOT NULL CONSTRAINT terminal_ota_approvals_ck_4 CHECK (phase IN ('APPLY','REBOOT','RECOVER')), revision BIGINT NOT NULL CONSTRAINT terminal_ota_approvals_ck_5 CHECK (revision > 0),
  requester_id VARCHAR(50) NOT NULL CONSTRAINT terminal_ota_approvals_ck_6 CHECK (requester_id <> ''), approver_id VARCHAR(50),
  requester_auth_rev BIGINT NOT NULL CONSTRAINT terminal_ota_approvals_ck_8 CHECK (requester_auth_rev > 0), approver_auth_rev BIGINT,
  binding_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_approvals_ck_10 CHECK (octet_length(binding_sha256)=32), approved_at TIMESTAMPTZ, valid_until TIMESTAMPTZ NOT NULL,
  CONSTRAINT terminal_ota_approvals_ck_13 CHECK ((approver_id IS NULL AND approver_auth_rev IS NULL AND approved_at IS NULL) OR
         (approver_id IS NOT NULL AND approver_id <> '' AND approver_id <> requester_id
          AND approver_auth_rev IS NOT NULL AND approver_auth_rev > 0 AND approved_at IS NOT NULL AND approved_at < valid_until)),
  UNIQUE (job_id,target_selector,phase,revision),
  UNIQUE (approval_id,phase,approver_id)
);
CREATE TABLE IF NOT EXISTS terminal_ota_idempotency (
  actor_id VARCHAR(50) NOT NULL, action TEXT NOT NULL, idem_key UUID NOT NULL,
  body_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_idempotency_ck_4 CHECK (octet_length(body_sha256)=32), resource_id UUID NOT NULL,
  response_status SMALLINT NOT NULL CONSTRAINT terminal_ota_idempotency_ck_6 CHECK (response_status BETWEEN 200 AND 299), response_body JSONB NOT NULL,
  PRIMARY KEY (actor_id,action,idem_key)
);
CREATE TABLE IF NOT EXISTS terminal_ota_attempts (
  attempt_id UUID PRIMARY KEY, job_id UUID NOT NULL, device_id VARCHAR(100) NOT NULL,
  parent_attempt_id UUID REFERENCES terminal_ota_attempts, row_version BIGINT NOT NULL CONSTRAINT terminal_ota_attempts_ck_5 CHECK (row_version > 0),
  claim_epoch BIGINT NOT NULL CONSTRAINT terminal_ota_attempts_ck_6 CHECK (claim_epoch > 0), pre_boot_id BYTEA CONSTRAINT terminal_ota_attempts_ck_7 CHECK (octet_length(pre_boot_id)=32),
  last_effect_at TIMESTAMPTZ, observed_at TIMESTAMPTZ, observed_version TEXT, restart_verified BOOLEAN NOT NULL DEFAULT false,
  verification_sha BYTEA CONSTRAINT terminal_ota_attempts_ck_12 CHECK (octet_length(verification_sha)=32), reason_code TEXT, status TEXT NOT NULL CONSTRAINT terminal_ota_attempts_ck_14 CHECK (status IN ('STAGING','STAGED','READY','APPLY_MAY_HAVE_STARTED','APPLIED_PENDING_REBOOT',
    'REBOOT_MAY_HAVE_STARTED','VERIFYING','UNKNOWN','RECOVERY_PENDING','RECOVERED','VERIFIED','CANCELLED','EXPIRED','FAILED')),
  FOREIGN KEY (job_id,device_id) REFERENCES terminal_ota_targets, CONSTRAINT terminal_ota_attempts_ck_16 CHECK (parent_attempt_id IS DISTINCT FROM attempt_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS terminal_ota_one_live_device ON terminal_ota_attempts(device_id)
  WHERE status IN ('STAGING','STAGED','READY','APPLY_MAY_HAVE_STARTED','APPLIED_PENDING_REBOOT',
    'REBOOT_MAY_HAVE_STARTED','VERIFYING','UNKNOWN','RECOVERY_PENDING');
CREATE TABLE IF NOT EXISTS terminal_ota_outbox (
  command_id UUID PRIMARY KEY, attempt_id UUID NOT NULL REFERENCES terminal_ota_attempts,
  action TEXT NOT NULL CONSTRAINT terminal_ota_outbox_ck_3 CHECK (action IN ('STAGE','APPLY','REBOOT','RECONCILE','RECOVER')),
  claim_epoch BIGINT NOT NULL CONSTRAINT terminal_ota_outbox_ck_4 CHECK (claim_epoch > 0), binding_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_outbox_ck_5 CHECK (octet_length(binding_sha256)=32),
  next_dispatch_at TIMESTAMPTZ NOT NULL, receipt_due_at TIMESTAMPTZ, send_lease_until TIMESTAMPTZ, closed_at TIMESTAMPTZ,
  approval_id UUID REFERENCES terminal_ota_approvals(approval_id), previous_command_id UUID,
  peer_cert_sha256 BYTEA CONSTRAINT terminal_ota_outbox_ck_12 CHECK (octet_length(peer_cert_sha256)=32), stream_sha256 BYTEA CONSTRAINT terminal_ota_outbox_ck_13 CHECK (octet_length(stream_sha256)=32),
  challenge BYTEA CONSTRAINT terminal_ota_outbox_ck_14 CHECK (octet_length(challenge)=32), observation_nonce BYTEA CONSTRAINT terminal_ota_outbox_ck_15 CHECK (octet_length(observation_nonce)=32),
  CONSTRAINT terminal_ota_outbox_ck_16 CHECK ((peer_cert_sha256 IS NULL AND stream_sha256 IS NULL AND challenge IS NULL) OR
         (peer_cert_sha256 IS NOT NULL AND stream_sha256 IS NOT NULL AND challenge IS NOT NULL)),
  UNIQUE (attempt_id,action,claim_epoch), UNIQUE (command_id,action)
);
CREATE INDEX IF NOT EXISTS terminal_ota_outbox_ready ON terminal_ota_outbox(next_dispatch_at,command_id) WHERE closed_at IS NULL;
CREATE TABLE IF NOT EXISTS terminal_ota_step_grants (
  command_id UUID PRIMARY KEY, approval_id UUID NOT NULL,
  phase TEXT NOT NULL CONSTRAINT terminal_ota_step_grants_ck_3 CHECK (phase IN ('APPLY','REBOOT','RECOVER')), approver_id VARCHAR(50) NOT NULL,
  grant_serial UUID NOT NULL UNIQUE, claim_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_step_grants_ck_6 CHECK (octet_length(claim_sha256)=32),
  issued_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL, CONSTRAINT terminal_ota_step_grants_ck_9 CHECK (issued_at < expires_at),
  FOREIGN KEY (approval_id,phase,approver_id)
    REFERENCES terminal_ota_approvals(approval_id,phase,approver_id),
  FOREIGN KEY (command_id,phase) REFERENCES terminal_ota_outbox(command_id,action)
);
CREATE TABLE IF NOT EXISTS terminal_ota_receipts (
  command_id UUID NOT NULL REFERENCES terminal_ota_outbox, sequence BIGINT NOT NULL CONSTRAINT terminal_ota_receipts_ck_2 CHECK (sequence > 0),
  outcome TEXT NOT NULL, facts_sha256 BYTEA NOT NULL CONSTRAINT terminal_ota_receipts_ck_4 CHECK (octet_length(facts_sha256)=32),
  received_at TIMESTAMPTZ NOT NULL, observed_version TEXT, boot_ref BYTEA CONSTRAINT terminal_ota_receipts_ck_7 CHECK (octet_length(boot_ref)=32),
  PRIMARY KEY (command_id,sequence)
);
CREATE TABLE IF NOT EXISTS terminal_ota_audit (
  event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, event_at TIMESTAMPTZ NOT NULL, actor_id VARCHAR(50),
  job_id UUID, attempt_id UUID, action TEXT NOT NULL, old_state TEXT, new_state TEXT, reason_code TEXT NOT NULL
);

CREATE OR REPLACE FUNCTION terminal_ota_append_only() RETURNS trigger LANGUAGE plpgsql AS $ota_append$
BEGIN
  RAISE EXCEPTION 'OTA audit and receipt records are append-only' USING ERRCODE='55000';
END
$ota_append$;
CREATE OR REPLACE TRIGGER terminal_ota_audit_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON terminal_ota_audit FOR EACH STATEMENT EXECUTE FUNCTION terminal_ota_append_only();
CREATE OR REPLACE TRIGGER terminal_ota_receipt_append_only
  BEFORE UPDATE OR DELETE OR TRUNCATE ON terminal_ota_receipts FOR EACH STATEMENT EXECUTE FUNCTION terminal_ota_append_only();

-- Inspect existing current-namespace shape before enabling any OTA table access.
DO $ota_shape$
DECLARE
    ns oid := current_schema()::regnamespace;
    item record;
    found_oid oid;
    actual text;
    expected_expr text;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_signers','environment:text!,key_id:text!,public_key:bytea!,valid_from:timestamptz!,valid_until:timestamptz!,revoked_at:timestamptz',4),
        ('terminal_ota_profiles','profile_id:uuid!,revision:bigint!,platform:text!,arch:text!,model_code:text!,hw_revision:text!,adapter_code:text!,native_recovery:text!,required_free_bytes:bigint!,requires_external_power:boolean!,requires_reboot:boolean!d,min_release_seq:bigint!,policy_digest:bytea!',7),
        ('terminal_ota_artifacts','file_id:uuid!,environment:text!,key_id:text!,profile_id:uuid!,profile_revision:bigint!,manifest:bytea!,manifest_sha256:bytea!,signature:bytea!,blob_sha256:bytea!,size_bytes:bigint!,object_id:uuid!,category:text!,release_seq:bigint!,target_version:text!,verifier_revision:bigint!,row_version:bigint!d,created_at:timestamptz!,revoked_at:timestamptz',16),
        ('terminal_ota_jobs','job_id:uuid!,file_id:uuid!,created_by:varchar(50)!,created_at:timestamptz!d,row_version:bigint!,window_rev:bigint!,window_start:timestamptz!,window_end:timestamptz!,iana_zone:text!,target_set_digest:bytea!,batch_size:integer!,status:text!',10),
        ('terminal_ota_targets','job_id:uuid!,device_id:varchar(100)!,enrollment_id:bigint!,enrollment_approved_at:timestamptz!,enrollment_token_sha256:bytea!,target_order:integer!,target_binding_sha256:bytea!,is_canary:boolean!,removed_at:timestamptz',7),
        ('terminal_ota_approvals','approval_id:uuid!,job_id:uuid!,target_selector:text!,phase:text!,revision:bigint!,requester_id:varchar(50)!,approver_id:varchar(50),requester_auth_rev:bigint!,approver_auth_rev:bigint,binding_sha256:bytea!,approved_at:timestamptz,valid_until:timestamptz!',10),
        ('terminal_ota_idempotency','actor_id:varchar(50)!,action:text!,idem_key:uuid!,body_sha256:bytea!,resource_id:uuid!,response_status:smallint!,response_body:jsonb!',3),
        ('terminal_ota_attempts','attempt_id:uuid!,job_id:uuid!,device_id:varchar(100)!,parent_attempt_id:uuid,row_version:bigint!,claim_epoch:bigint!,pre_boot_id:bytea,last_effect_at:timestamptz,observed_at:timestamptz,observed_version:text,restart_verified:boolean!d,verification_sha:bytea,reason_code:text,status:text!',9),
        ('terminal_ota_outbox','command_id:uuid!,attempt_id:uuid!,action:text!,claim_epoch:bigint!,binding_sha256:bytea!,next_dispatch_at:timestamptz!,receipt_due_at:timestamptz,send_lease_until:timestamptz,closed_at:timestamptz,approval_id:uuid,previous_command_id:uuid,peer_cert_sha256:bytea,stream_sha256:bytea,challenge:bytea,observation_nonce:bytea',13),
        ('terminal_ota_step_grants','command_id:uuid!,approval_id:uuid!,phase:text!,approver_id:varchar(50)!,grant_serial:uuid!,claim_sha256:bytea!,issued_at:timestamptz!,expires_at:timestamptz!',7),
        ('terminal_ota_receipts','command_id:uuid!,sequence:bigint!,outcome:text!,facts_sha256:bytea!,received_at:timestamptz!,observed_version:text,boot_ref:bytea',5),
        ('terminal_ota_audit','event_id:bigint!a,event_at:timestamptz!,actor_id:varchar(50),job_id:uuid,attempt_id:uuid,action:text!,old_state:text,new_state:text,reason_code:text!',1)
    ) AS expected(relation,columns,checks)
    LOOP
        SELECT t.oid INTO found_oid FROM pg_class t WHERE t.relnamespace=ns AND t.relname=item.relation
            AND t.relkind='r' AND t.relpersistence='p' AND NOT t.relispartition AND NOT t.relrowsecurity;
        SELECT string_agg(a.attname||':'||
            replace(replace(format_type(a.atttypid,a.atttypmod),'character varying','varchar'),'timestamp with time zone','timestamptz')
            ||CASE WHEN a.attnotnull THEN '!' ELSE '' END||a.attidentity::text||a.attgenerated::text
            ||CASE WHEN a.atthasdef THEN 'd' ELSE '' END,',' ORDER BY a.attnum)
        INTO actual FROM pg_attribute a WHERE a.attrelid=found_oid AND a.attnum>0 AND NOT a.attisdropped;
        IF actual IS DISTINCT FROM item.columns OR
            (SELECT count(*) FROM pg_constraint c WHERE c.conrelid=found_oid AND c.contype<>'n')<>item.checks OR
            EXISTS(SELECT FROM pg_constraint c WHERE c.conrelid=found_oid AND NOT c.convalidated)
        THEN
            RAISE EXCEPTION 'incompatible OTA table %', item.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_signers','p','1 2'),
        ('terminal_ota_profiles','p','1 2'),
        ('terminal_ota_artifacts','p','1'),
        ('terminal_ota_artifacts','u','11'),
        ('terminal_ota_artifacts','u','2 7'),
        ('terminal_ota_jobs','p','1'),
        ('terminal_ota_targets','p','1 2'),
        ('terminal_ota_targets','u','1 6'),
        ('terminal_ota_approvals','p','1'),
        ('terminal_ota_approvals','u','2 3 4 5'),
        ('terminal_ota_approvals','u','1 4 7'),
        ('terminal_ota_idempotency','p','1 2 3'),
        ('terminal_ota_attempts','p','1'),
        ('terminal_ota_outbox','p','1'),
        ('terminal_ota_outbox','u','2 3 4'),
        ('terminal_ota_outbox','u','1 3'),
        ('terminal_ota_step_grants','p','1'),
        ('terminal_ota_step_grants','u','5'),
        ('terminal_ota_receipts','p','1 2'),
        ('terminal_ota_audit','p','1')
    ) AS expected(relation,kind,columns)
    LOOP
        IF NOT EXISTS(
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_index i ON i.indexrelid=c.conindid
            WHERE t.relnamespace=ns AND t.relname=item.relation AND c.contype::text=item.kind
                AND array_to_string(c.conkey,' ')=item.columns AND NOT c.condeferrable
                AND i.indrelid=t.oid AND i.indisunique AND i.indisvalid AND i.indisready
                AND i.indisprimary=(item.kind='p') AND NOT i.indnullsnotdistinct
                AND i.indkey::text=item.columns AND i.indpred IS NULL AND i.indexprs IS NULL
        ) THEN
            RAISE EXCEPTION 'incompatible OTA key on %',item.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_artifacts','1','files','file_id','r'),
        ('terminal_ota_artifacts','2 3','terminal_ota_signers','environment,key_id','a'),
        ('terminal_ota_artifacts','4 5','terminal_ota_profiles','profile_id,revision','a'),
        ('terminal_ota_jobs','2','terminal_ota_artifacts','file_id','a'),
        ('terminal_ota_targets','1','terminal_ota_jobs','job_id','a'),
        ('terminal_ota_approvals','2','terminal_ota_jobs','job_id','a'),
        ('terminal_ota_attempts','4','terminal_ota_attempts','attempt_id','a'),
        ('terminal_ota_attempts','2 3','terminal_ota_targets','job_id,device_id','a'),
        ('terminal_ota_outbox','2','terminal_ota_attempts','attempt_id','a'),
        ('terminal_ota_outbox','10','terminal_ota_approvals','approval_id','a'),
        ('terminal_ota_step_grants','2 3 4','terminal_ota_approvals','approval_id,phase,approver_id','a'),
        ('terminal_ota_step_grants','1 3','terminal_ota_outbox','command_id,action','a'),
        ('terminal_ota_receipts','1','terminal_ota_outbox','command_id','a')
    ) AS expected(relation,columns,parent,parent_columns,delete_action)
    LOOP
        IF NOT EXISTS(
            SELECT 1 FROM pg_constraint c JOIN pg_class t ON t.oid=c.conrelid JOIN pg_class p ON p.oid=c.confrelid
            WHERE t.relnamespace=ns AND t.relname=item.relation AND c.contype='f'
                AND p.relnamespace=ns AND p.relname=item.parent AND array_to_string(c.conkey,' ')=item.columns
                AND (SELECT string_agg(a.attname,',' ORDER BY k.ord)
                    FROM unnest(c.confkey) WITH ORDINALITY AS k(num,ord)
                    JOIN pg_attribute a ON a.attrelid=p.oid AND a.attnum=k.num)=item.parent_columns
                AND NOT c.condeferrable AND c.confmatchtype='s' AND c.confupdtype='a' AND c.confdeltype::text=item.delete_action
        ) THEN
            RAISE EXCEPTION 'incompatible OTA foreign key on %',item.relation USING ERRCODE='42P16';
        END IF;
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_signers','terminal_ota_signers_ck_1','environment IN (''fixture'',''release'')'),
        ('terminal_ota_signers','terminal_ota_signers_ck_3','octet_length(public_key)=32'),
        ('terminal_ota_signers','terminal_ota_signers_ck_7','valid_from < valid_until'),
        ('terminal_ota_profiles','terminal_ota_profiles_ck_2','revision > 0'),
        ('terminal_ota_profiles','terminal_ota_profiles_ck_3','platform IN (''windows'',''linux'',''android'',''macos'')'),
        ('terminal_ota_profiles','terminal_ota_profiles_ck_8','native_recovery IN (''NONE'',''A_B'',''VENDOR_NATIVE'')'),
        ('terminal_ota_profiles','terminal_ota_profiles_ck_9','required_free_bytes > 0'),
        ('terminal_ota_profiles','terminal_ota_profiles_ck_12','min_release_seq > 0'),
        ('terminal_ota_profiles','terminal_ota_profiles_ck_13','octet_length(policy_digest)=32'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_6','octet_length(manifest) BETWEEN 1 AND 65536'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_7','octet_length(manifest_sha256)=32'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_8','octet_length(signature)=64'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_9','octet_length(blob_sha256)=32'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_10','size_bytes > 0'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_12','category IN (''os'',''firmware'')'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_13','release_seq > 0'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_14','target_version <> '''''),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_15','verifier_revision > 0'),
        ('terminal_ota_artifacts','terminal_ota_artifacts_ck_16','row_version > 0'),
        ('terminal_ota_jobs','terminal_ota_jobs_ck_3','created_by <> '''''),
        ('terminal_ota_jobs','terminal_ota_jobs_ck_5','row_version > 0'),
        ('terminal_ota_jobs','terminal_ota_jobs_ck_6','window_rev > 0'),
        ('terminal_ota_jobs','terminal_ota_jobs_ck_9','iana_zone <> '''''),
        ('terminal_ota_jobs','terminal_ota_jobs_ck_10','octet_length(target_set_digest)=32'),
        ('terminal_ota_jobs','terminal_ota_jobs_ck_11','batch_size BETWEEN 1 AND 5'),
        ('terminal_ota_jobs','terminal_ota_jobs_ck_12','window_start < window_end'),
        ('terminal_ota_jobs','terminal_ota_jobs_ck_13','status IN (''DRAFT'',''APPROVED_FOR_STAGE'',''ACTIVE'',''STOPPED'',''CANCELLED'',''EXPIRED'',''FINISHED'')'),
        ('terminal_ota_targets','terminal_ota_targets_ck_3','enrollment_id > 0'),
        ('terminal_ota_targets','terminal_ota_targets_ck_5','octet_length(enrollment_token_sha256)=32'),
        ('terminal_ota_targets','terminal_ota_targets_ck_6','target_order > 0'),
        ('terminal_ota_targets','terminal_ota_targets_ck_7','octet_length(target_binding_sha256)=32'),
        ('terminal_ota_approvals','terminal_ota_approvals_ck_4','phase IN (''APPLY'',''REBOOT'',''RECOVER'')'),
        ('terminal_ota_approvals','terminal_ota_approvals_ck_5','revision > 0'),
        ('terminal_ota_approvals','terminal_ota_approvals_ck_6','requester_id <> '''''),
        ('terminal_ota_approvals','terminal_ota_approvals_ck_8','requester_auth_rev > 0'),
        ('terminal_ota_approvals','terminal_ota_approvals_ck_10','octet_length(binding_sha256)=32'),
        ('terminal_ota_approvals','terminal_ota_approvals_ck_13','(approver_id IS NULL AND approver_auth_rev IS NULL AND approved_at IS NULL) OR
         (approver_id IS NOT NULL AND approver_id <> '''' AND approver_id <> requester_id
          AND approver_auth_rev IS NOT NULL AND approver_auth_rev > 0 AND approved_at IS NOT NULL AND approved_at < valid_until)'),
        ('terminal_ota_idempotency','terminal_ota_idempotency_ck_4','octet_length(body_sha256)=32'),
        ('terminal_ota_idempotency','terminal_ota_idempotency_ck_6','response_status BETWEEN 200 AND 299'),
        ('terminal_ota_attempts','terminal_ota_attempts_ck_5','row_version > 0'),
        ('terminal_ota_attempts','terminal_ota_attempts_ck_6','claim_epoch > 0'),
        ('terminal_ota_attempts','terminal_ota_attempts_ck_7','octet_length(pre_boot_id)=32'),
        ('terminal_ota_attempts','terminal_ota_attempts_ck_12','octet_length(verification_sha)=32'),
        ('terminal_ota_attempts','terminal_ota_attempts_ck_14','status IN (''STAGING'',''STAGED'',''READY'',''APPLY_MAY_HAVE_STARTED'',''APPLIED_PENDING_REBOOT'',
    ''REBOOT_MAY_HAVE_STARTED'',''VERIFYING'',''UNKNOWN'',''RECOVERY_PENDING'',''RECOVERED'',''VERIFIED'',''CANCELLED'',''EXPIRED'',''FAILED'')'),
        ('terminal_ota_attempts','terminal_ota_attempts_ck_16','parent_attempt_id IS DISTINCT FROM attempt_id'),
        ('terminal_ota_outbox','terminal_ota_outbox_ck_3','action IN (''STAGE'',''APPLY'',''REBOOT'',''RECONCILE'',''RECOVER'')'),
        ('terminal_ota_outbox','terminal_ota_outbox_ck_4','claim_epoch > 0'),
        ('terminal_ota_outbox','terminal_ota_outbox_ck_5','octet_length(binding_sha256)=32'),
        ('terminal_ota_outbox','terminal_ota_outbox_ck_12','octet_length(peer_cert_sha256)=32'),
        ('terminal_ota_outbox','terminal_ota_outbox_ck_13','octet_length(stream_sha256)=32'),
        ('terminal_ota_outbox','terminal_ota_outbox_ck_14','octet_length(challenge)=32'),
        ('terminal_ota_outbox','terminal_ota_outbox_ck_15','octet_length(observation_nonce)=32'),
        ('terminal_ota_outbox','terminal_ota_outbox_ck_16','(peer_cert_sha256 IS NULL AND stream_sha256 IS NULL AND challenge IS NULL) OR
         (peer_cert_sha256 IS NOT NULL AND stream_sha256 IS NOT NULL AND challenge IS NOT NULL)'),
        ('terminal_ota_step_grants','terminal_ota_step_grants_ck_3','phase IN (''APPLY'',''REBOOT'',''RECOVER'')'),
        ('terminal_ota_step_grants','terminal_ota_step_grants_ck_6','octet_length(claim_sha256)=32'),
        ('terminal_ota_step_grants','terminal_ota_step_grants_ck_9','issued_at < expires_at'),
        ('terminal_ota_receipts','terminal_ota_receipts_ck_2','sequence > 0'),
        ('terminal_ota_receipts','terminal_ota_receipts_ck_4','octet_length(facts_sha256)=32'),
        ('terminal_ota_receipts','terminal_ota_receipts_ck_7','octet_length(boot_ref)=32')
    ) AS expected(relation,name,predicate)
    LOOP
        SELECT t.oid INTO found_oid FROM pg_class t WHERE t.relnamespace=ns AND t.relname=item.relation;
        SELECT pg_get_expr(c.conbin,c.conrelid) INTO actual FROM pg_constraint c
        WHERE c.conrelid=found_oid AND c.conname=item.name AND c.contype='c' AND NOT c.connoinherit;
        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT terminal_ota_migration_probe CHECK (%s) NOT VALID',
            found_oid::regclass,item.predicate);
        SELECT pg_get_expr(c.conbin,c.conrelid) INTO expected_expr FROM pg_constraint c
        WHERE c.conrelid=found_oid AND c.conname='terminal_ota_migration_probe';
        IF actual IS DISTINCT FROM expected_expr THEN
            RAISE EXCEPTION 'incompatible OTA check %.%',item.relation,item.name USING ERRCODE='42P16';
        END IF;
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT terminal_ota_migration_probe',found_oid::regclass);
    END LOOP;

    FOR item IN SELECT * FROM (VALUES
        ('terminal_ota_jobs_created_idx','terminal_ota_jobs','4 1','3 3',false,NULL),
        ('terminal_ota_one_live_device','terminal_ota_attempts','3','0',true,
            $$status IN ('STAGING','STAGED','READY','APPLY_MAY_HAVE_STARTED','APPLIED_PENDING_REBOOT',
                'REBOOT_MAY_HAVE_STARTED','VERIFYING','UNKNOWN','RECOVERY_PENDING')$$),
        ('terminal_ota_outbox_ready','terminal_ota_outbox','6 1','0 0',false,'closed_at IS NULL')
    ) AS expected(name,relation,columns,ordering,is_unique,predicate)
    LOOP
        SELECT t.oid INTO found_oid FROM pg_class t WHERE t.relnamespace=ns AND t.relname=item.relation;
        expected_expr := NULL;
        IF item.predicate IS NOT NULL THEN
            EXECUTE format('ALTER TABLE %s ADD CONSTRAINT terminal_ota_migration_probe CHECK (%s) NOT VALID',
                found_oid::regclass,item.predicate);
            SELECT pg_get_expr(c.conbin,c.conrelid) INTO expected_expr FROM pg_constraint c
            WHERE c.conrelid=found_oid AND c.conname='terminal_ota_migration_probe';
            EXECUTE format('ALTER TABLE %s DROP CONSTRAINT terminal_ota_migration_probe',found_oid::regclass);
        END IF;
        IF NOT EXISTS(
            SELECT 1 FROM pg_index i JOIN pg_class ix ON ix.oid=i.indexrelid JOIN pg_am am ON am.oid=ix.relam
            WHERE i.indrelid=found_oid AND ix.relnamespace=ns AND ix.relname=item.name AND am.amname='btree'
                AND i.indisunique=item.is_unique AND NOT i.indisprimary AND i.indisvalid AND i.indisready
                AND i.indkey::text=item.columns AND i.indoption::text=item.ordering AND i.indexprs IS NULL
                AND pg_get_expr(i.indpred,i.indrelid) IS NOT DISTINCT FROM expected_expr
        ) THEN
            RAISE EXCEPTION 'incompatible OTA index %',item.name USING ERRCODE='42P16';
        END IF;
    END LOOP;
END
$ota_shape$;

-- Keep signed profile revisions and artifact bindings stable for every issued
-- attempt. Trust withdrawal changes only its state and revision.
CREATE OR REPLACE FUNCTION terminal_ota_immutable_trust() RETURNS trigger LANGUAGE plpgsql AS $ota_immutable$
BEGIN
    IF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'terminal_ota_artifacts' THEN
        IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL AND NEW.row_version=OLD.row_version+1
            AND (to_jsonb(NEW)-'revoked_at'-'row_version')=(to_jsonb(OLD)-'revoked_at'-'row_version') THEN
            RETURN NEW;
        END IF;
    ELSIF TG_OP = 'UPDATE' AND TG_TABLE_NAME = 'terminal_ota_signers' THEN
        IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
            AND (to_jsonb(NEW)-'revoked_at')=(to_jsonb(OLD)-'revoked_at') THEN
            RETURN NEW;
        END IF;
    END IF;
    RAISE EXCEPTION 'OTA trust material is immutable' USING ERRCODE='55000';
END
$ota_immutable$;
CREATE OR REPLACE TRIGGER terminal_ota_immutable_profile
    BEFORE UPDATE OR DELETE ON terminal_ota_profiles FOR EACH ROW EXECUTE FUNCTION terminal_ota_immutable_trust();
CREATE OR REPLACE TRIGGER terminal_ota_immutable_signer
    BEFORE UPDATE OR DELETE ON terminal_ota_signers FOR EACH ROW EXECUTE FUNCTION terminal_ota_immutable_trust();
CREATE OR REPLACE TRIGGER terminal_ota_immutable_artifact
    BEFORE UPDATE OR DELETE ON terminal_ota_artifacts FOR EACH ROW EXECUTE FUNCTION terminal_ota_immutable_trust();

CREATE OR REPLACE FUNCTION terminal_ota_device_retention() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $ota_retention$
BEGIN
    IF EXISTS (SELECT FROM terminal_ota_attempts WHERE device_id=OLD.id
        AND status IN ('APPLY_MAY_HAVE_STARTED','APPLIED_PENDING_REBOOT','REBOOT_MAY_HAVE_STARTED',
            'VERIFYING','UNKNOWN','RECOVERY_PENDING')) THEN
        RAISE EXCEPTION 'device has an unresolved OTA attempt' USING ERRCODE='55000';
    END IF;
    UPDATE terminal_ota_outbox o SET closed_at=clock_timestamp()
        FROM terminal_ota_attempts a WHERE a.device_id=OLD.id AND a.attempt_id=o.attempt_id
            AND a.status IN ('STAGING','STAGED','READY') AND o.closed_at IS NULL;
    UPDATE terminal_ota_attempts SET status='CANCELLED',row_version=row_version+1,reason_code='DEVICE_REMOVED'
        WHERE device_id=OLD.id AND status IN ('STAGING','STAGED','READY');
    UPDATE terminal_ota_targets SET removed_at=clock_timestamp() WHERE device_id=OLD.id AND removed_at IS NULL;
    RETURN OLD;
END
$ota_retention$;
CREATE OR REPLACE TRIGGER terminal_ota_keep_unresolved_device
    BEFORE DELETE ON devices FOR EACH ROW EXECUTE FUNCTION terminal_ota_device_retention();

REVOKE ALL ON SEQUENCE terminal_ota_audit_event_id_seq FROM PUBLIC;
REVOKE ALL ON TABLE terminal_ota_signers, terminal_ota_profiles, terminal_ota_artifacts,
    terminal_ota_jobs, terminal_ota_targets, terminal_ota_approvals, terminal_ota_idempotency,
    terminal_ota_attempts, terminal_ota_outbox, terminal_ota_step_grants, terminal_ota_receipts,
    terminal_ota_audit FROM PUBLIC;

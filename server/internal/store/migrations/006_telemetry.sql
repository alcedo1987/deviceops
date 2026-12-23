-- Establish the telemetry baseline and its constraints in a new database.

CREATE TABLE telemetry.fault_logs (
    id VARCHAR(50) PRIMARY KEY,           -- 日志唯一标识，格式：LOG-001
    device_id VARCHAR(100) NOT NULL,       -- 关联的设备 ID（外键，指向 devices.id）
    timestamp TIMESTAMPTZ NOT NULL,          -- 故障发生时间
    type VARCHAR(50) NOT NULL,             -- 故障类型：hardware/software/network/medicine_stock
    severity VARCHAR(50) NOT NULL,         -- 严重程度：low/medium/high/critical
    message TEXT NOT NULL,                 -- 故障描述信息
    resolved BOOLEAN NOT NULL,             -- 是否已解决
    resolved_at TIMESTAMPTZ                -- 解决时间，允许为 NULL（未解决时）
);

CREATE INDEX idx_fault_logs_device_id ON telemetry.fault_logs(device_id);

CREATE INDEX idx_fault_logs_timestamp ON telemetry.fault_logs(timestamp);

CREATE TABLE telemetry.device_telemetry_samples (
    id BIGSERIAL PRIMARY KEY,
    device_id VARCHAR(100) NOT NULL REFERENCES fleet.devices(id) ON DELETE CASCADE,
    cpu_percent REAL,
    memory_percent REAL,
    disk_percent REAL,
    network_rx_bytes BIGINT,
    network_tx_bytes BIGINT,
    uptime_seconds INT,
    source VARCHAR(32) NOT NULL DEFAULT 'agent_report',
    reported_at TIMESTAMPTZ,
    received_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX idx_device_telemetry_device_received
    ON telemetry.device_telemetry_samples(device_id, received_at DESC);

CREATE TABLE telemetry.mole_device_profiles (
    device_id varchar(100) PRIMARY KEY REFERENCES fleet.devices(id) ON DELETE CASCADE,
    profile_revision integer NOT NULL CHECK (profile_revision > 0),
    enrollment_id bigint NOT NULL,
    enrollment_approved_at timestamptz NOT NULL,
    process_mode smallint NOT NULL CHECK (process_mode BETWEEN 0 AND 2),
    required_peripheral_mask smallint NOT NULL CHECK (required_peripheral_mask BETWEEN 0 AND 7)
);

CREATE TABLE telemetry.mole_profile_aliases (
    device_id varchar(100) NOT NULL REFERENCES telemetry.mole_device_profiles(device_id) ON DELETE CASCADE,
    app_alias_id smallint NOT NULL CHECK (app_alias_id BETWEEN 1 AND 32767),
    PRIMARY KEY (device_id, app_alias_id)
);

CREATE TABLE telemetry.mole_profile_audit (
    event_id uuid PRIMARY KEY,
    device_id varchar(100) NOT NULL,
    actor_user_id varchar(50) NOT NULL,
    old_revision integer NOT NULL CHECK (old_revision >= 0),
    new_revision integer NOT NULL CONSTRAINT mole_audit_revision_check CHECK (new_revision > old_revision),
    old_mode smallint NOT NULL CHECK (old_mode BETWEEN 0 AND 2),
    new_mode smallint NOT NULL CHECK (new_mode BETWEEN 0 AND 2),
    changed_at timestamptz NOT NULL
);

CREATE TABLE telemetry.mole_latest (
    device_id varchar(100) NOT NULL REFERENCES fleet.devices(id) ON DELETE CASCADE,
    group_kind smallint NOT NULL CHECK (group_kind BETWEEN 1 AND 4),
    PRIMARY KEY (device_id, group_kind),
    enrollment_id bigint NOT NULL REFERENCES fleet.device_enrollments(id) ON DELETE CASCADE,
    enrollment_approved_at timestamptz NOT NULL,
    profile_revision integer NOT NULL CONSTRAINT mole_latest_profile_revision_check CHECK (profile_revision >= 0 AND (group_kind <> 4 OR profile_revision > 0)),
    sampled_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL,
    purge_after timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32),
    availability smallint NOT NULL CHECK (availability BETWEEN 1 AND 4),
    peripheral_availability smallint CHECK (peripheral_availability BETWEEN 1 AND 4),
    cpu_bp smallint CHECK (cpu_bp BETWEEN 0 AND 10000),
    memory_bp smallint CHECK (memory_bp BETWEEN 0 AND 10000),
    disk_bp smallint CHECK (disk_bp BETWEEN 0 AND 10000),
    managed_count smallint CHECK (managed_count BETWEEN 0 AND 20),
    power_source smallint CHECK (power_source BETWEEN 1 AND 3),
    battery_bucket smallint CHECK (battery_bucket BETWEEN 1 AND 6),
    battery_health smallint CHECK (battery_health BETWEEN 1 AND 3),
    lock_state smallint CHECK (lock_state BETWEEN 1 AND 3),
    assist_state smallint CHECK (assist_state BETWEEN 1 AND 3),
    CONSTRAINT mole_sample_time CHECK (sampled_at BETWEEN received_at - interval '120 seconds' AND received_at + interval '5 seconds'),
    CONSTRAINT mole_retention CHECK (purge_after = received_at + interval '23 hours' AND expires_at = received_at + interval '24 hours'),
    CONSTRAINT mole_resource_shape CHECK ((group_kind = 1 AND availability = 1) = (num_nonnulls(cpu_bp,memory_bp,disk_bp) > 0)),
    CONSTRAINT mole_desktop_shape CHECK (
        CASE WHEN group_kind = 3 AND availability = 1 THEN num_nonnulls(lock_state,assist_state) BETWEEN 1 AND 2
             ELSE num_nonnulls(lock_state,assist_state) = 0 END),
    CONSTRAINT mole_power_shape CHECK (
        ((group_kind = 2) = (peripheral_availability IS NOT NULL)) AND
        (CASE WHEN group_kind = 2 AND availability = 1 THEN num_nonnulls(power_source,battery_bucket,battery_health) BETWEEN 1 AND 3
              ELSE num_nonnulls(power_source,battery_bucket,battery_health) = 0 END)),
    CONSTRAINT mole_no_battery_shape CHECK (
        battery_bucket IS DISTINCT FROM 5 OR (battery_health IS NULL AND power_source IS DISTINCT FROM 2)),
    CONSTRAINT mole_process_shape CHECK ((group_kind = 4 AND availability = 1) = (managed_count IS NOT NULL))
);

CREATE TABLE telemetry.mole_latest_peripherals (
    device_id varchar(100) NOT NULL,
    group_kind smallint NOT NULL DEFAULT 2 CHECK (group_kind = 2),
    class_code smallint NOT NULL CHECK (class_code BETWEEN 1 AND 3),
    count smallint CHECK (count BETWEEN 0 AND 20),
    check_result smallint NOT NULL CHECK (check_result BETWEEN 1 AND 5),
    PRIMARY KEY (device_id, group_kind, class_code),
    FOREIGN KEY (device_id, group_kind) REFERENCES telemetry.mole_latest(device_id, group_kind) ON DELETE CASCADE
);

CREATE TABLE telemetry.mole_latest_processes (
    device_id varchar(100) NOT NULL,
    group_kind smallint NOT NULL DEFAULT 4 CHECK (group_kind = 4),
    app_alias_id smallint NOT NULL CHECK (app_alias_id BETWEEN 1 AND 32767),
    rank smallint NOT NULL CHECK (rank BETWEEN 1 AND 20),
    process_state smallint NOT NULL CHECK (process_state BETWEEN 1 AND 3),
    cpu_bucket smallint CHECK (cpu_bucket BETWEEN 1 AND 4),
    rss_bucket smallint CHECK (rss_bucket BETWEEN 1 AND 4),
    PRIMARY KEY (device_id, group_kind, app_alias_id),
    UNIQUE (device_id, rank),
    FOREIGN KEY (device_id, group_kind) REFERENCES telemetry.mole_latest(device_id, group_kind) ON DELETE CASCADE
);

CREATE INDEX mole_profile_audit_device_idx ON telemetry.mole_profile_audit(device_id, changed_at, event_id);

CREATE INDEX mole_latest_purge_idx ON telemetry.mole_latest(purge_after, device_id, group_kind);

CREATE FUNCTION telemetry.mole_reset_device_state(target_id varchar, clear_all boolean)
RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $mole_reset$
BEGIN
    UPDATE telemetry.mole_device_profiles SET
        profile_revision = LEAST(profile_revision::bigint + 1, 2147483647),
        process_mode = 0
    WHERE device_id=target_id AND process_mode<>0;
    DELETE FROM telemetry.mole_profile_aliases WHERE device_id=target_id;
    DELETE FROM telemetry.mole_latest WHERE device_id=target_id AND (clear_all OR group_kind=4);
END
$mole_reset$;

CREATE FUNCTION telemetry.mole_label_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $mole_label$
BEGIN
    IF TG_OP='INSERT' THEN
        PERFORM telemetry.mole_reset_device_state(NEW.device_id,false);
    ELSIF TG_OP='DELETE' THEN
        PERFORM telemetry.mole_reset_device_state(OLD.device_id,false);
    ELSIF ROW(NEW.device_id,NEW.key,NEW.value) IS DISTINCT FROM ROW(OLD.device_id,OLD.key,OLD.value) THEN
        PERFORM telemetry.mole_reset_device_state(OLD.device_id,false);
        IF NEW.device_id<>OLD.device_id THEN
            PERFORM telemetry.mole_reset_device_state(NEW.device_id,false);
        END IF;
    END IF;
    RETURN NULL;
END
$mole_label$;

CREATE FUNCTION telemetry.mole_enrollment_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $mole_enroll$
BEGIN
    IF TG_OP='DELETE' THEN
        PERFORM telemetry.mole_reset_device_state(OLD.device_id,true);
    ELSIF ROW(NEW.status,NEW.device_token,NEW.approved_at,NEW.installer_key_id)
            IS DISTINCT FROM ROW(OLD.status,OLD.device_token,OLD.approved_at,OLD.installer_key_id) THEN
        PERFORM telemetry.mole_reset_device_state(NEW.device_id,true);
    ELSIF ROW(NEW.target_org_project_id,NEW.target_org_labels)
            IS DISTINCT FROM ROW(OLD.target_org_project_id,OLD.target_org_labels) THEN
        PERFORM telemetry.mole_reset_device_state(NEW.device_id,false);
    END IF;
    RETURN NULL;
END
$mole_enroll$;

CREATE FUNCTION telemetry.mole_device_token_change() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $mole_token$
BEGIN
    PERFORM telemetry.mole_reset_device_state(NEW.id,true);
    RETURN NULL;
END
$mole_token$;

CREATE TRIGGER mole_labels_reset_state
AFTER INSERT OR DELETE OR UPDATE ON fleet.device_labels
FOR EACH ROW EXECUTE FUNCTION telemetry.mole_label_change();

CREATE TRIGGER mole_enrollment_reset_state
AFTER DELETE OR UPDATE OF status,device_token,approved_at,installer_key_id,target_org_project_id,target_org_labels ON fleet.device_enrollments
FOR EACH ROW EXECUTE FUNCTION telemetry.mole_enrollment_change();

CREATE TRIGGER mole_token_reset_state
AFTER UPDATE OF token ON fleet.devices
FOR EACH ROW WHEN (OLD.token IS DISTINCT FROM NEW.token) EXECUTE FUNCTION telemetry.mole_device_token_change();

CREATE FUNCTION telemetry.mole_profile_audit_append_only() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $mole_audit$
BEGIN
    RAISE EXCEPTION 'Mole profile audit is append-only' USING ERRCODE='55000';
END
$mole_audit$;

CREATE TRIGGER mole_profile_audit_no_rewrite
BEFORE UPDATE OR DELETE OR TRUNCATE ON telemetry.mole_profile_audit
FOR EACH STATEMENT EXECUTE FUNCTION telemetry.mole_profile_audit_append_only();

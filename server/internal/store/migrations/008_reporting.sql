-- One row per device. Only an unambiguous complete path with an existing
-- catalog node is projected. Request-specific access remains in the dataset plan.
CREATE VIEW reporting.device_current_v WITH (security_barrier = true) AS
SELECT d.id AS device_id,
       d.name,
       CASE lower(btrim(d.platform))
           WHEN 'win' THEN 'windows'
           WHEN 'windows' THEN 'windows'
           WHEN 'and' THEN 'android'
           WHEN 'android' THEN 'android'
           WHEN 'linux' THEN 'linux'
           WHEN 'mac' THEN 'macos'
           WHEN 'macos' THEN 'macos'
           WHEN 'darwin' THEN 'macos'
           ELSE 'unknown'
       END AS platform,
       CASE WHEN d.status = 'online' AND d.last_heartbeat < CURRENT_TIMESTAMP - interval '90 seconds'
            THEN 'offline' ELSE d.status END AS status,
       d.last_heartbeat,
       organization.project_id,
       organization.org_node_id,
       organization.org_path
FROM fleet.devices AS d
LEFT JOIN LATERAL (
    WITH complete_paths AS (
        SELECT p.id AS project_id,
               jsonb_agg(jsonb_build_object('key', dimension.key, 'value', label.value)
                         ORDER BY dimension.ordinal) AS path,
               array_agg(label.value::text ORDER BY dimension.ordinal) AS org_path,
               count(*) OVER () AS candidate_count
        FROM fleet.projects AS p
        CROSS JOIN LATERAL unnest(p.dimensions) WITH ORDINALITY AS dimension(key, ordinal)
        JOIN fleet.label_keys AS key ON key.key = dimension.key AND key.kind = 'dimension'
        JOIN fleet.device_labels AS label
          ON label.device_id = d.id AND label.key = dimension.key AND label.value <> ''
        GROUP BY p.id
        HAVING count(DISTINCT dimension.key) = cardinality(p.dimensions)
    )
    SELECT candidate.project_id, registered.node_id::text AS org_node_id, candidate.org_path
    FROM complete_paths AS candidate
    JOIN fleet.project_organization_paths AS registered
      ON registered.project_id = candidate.project_id AND registered.path = candidate.path
    WHERE candidate.candidate_count = 1 AND registered.node_id ~ '^[0-9a-f]{64}$'
) AS organization ON true;

REVOKE ALL ON reporting.device_current_v FROM PUBLIC;
GRANT SELECT ON reporting.device_current_v TO deviceops_app, deviceops_ro;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA iam, fleet, ops, delivery, telemetry, jarvis TO deviceops_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA iam, fleet, ops, delivery, telemetry, jarvis TO deviceops_app;

REVOKE UPDATE, DELETE, TRUNCATE ON
    iam.account_security_audit_events, iam.rbac_audit,
    fleet.enrollment_installer_key_events, fleet.device_enrollment_approval_audit, fleet.bootstrap_link_events, fleet.setup_audit,
    ops.terminal_policy_audit, ops.terminal_file_pull_audit, ops.terminal_config_audit, ops.terminal_config_receipts,
    delivery.terminal_ota_audit, delivery.terminal_ota_receipts,
    telemetry.mole_profile_audit, jarvis.query_audit
FROM deviceops_app;

-- Lifecycle storage retains the original app UPDATE path, limited to its
-- state, validity and outcome columns; identity and scope remain snapshots.
REVOKE UPDATE, DELETE, TRUNCATE ON ops.remote_desktop_sessions FROM deviceops_app;
GRANT UPDATE (status, end_reason, confirmed_at, expires_at, ended_at, duration_ms,
              renew_count, last_renewed_at, takeover_by_session)
ON ops.remote_desktop_sessions TO deviceops_app;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA iam, fleet, ops, delivery, telemetry, jarvis FROM PUBLIC;
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
GRANT EXECUTE ON FUNCTION telemetry.mole_reset_device_state(varchar, boolean) TO deviceops_app;

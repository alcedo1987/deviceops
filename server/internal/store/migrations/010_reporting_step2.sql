-- Migration Apply runs in a transaction. Build these indexes in a maintenance
-- window: CREATE INDEX blocks writes to fault_logs until the transaction commits.
CREATE INDEX idx_fault_logs_device_timestamp_id
    ON telemetry.fault_logs (device_id, timestamp DESC, id DESC);

CREATE INDEX idx_fault_logs_open_device_timestamp_id
    ON telemetry.fault_logs (device_id, timestamp DESC, id DESC) WHERE resolved = false;

CREATE VIEW reporting.delivery_device_outcomes_v WITH (security_barrier = true) AS
SELECT rt.task_id,
       left(regexp_replace(rt.name COLLATE "C", U&'[\0001-\001F\007F-\009F]', ' ', 'g'), 128) AS task_name,
       rt.status AS task_status,
       rt.strategy,
       rt.file_type,
       rb.is_seed_batch,
       btrim(coalesce(rt.install_args, '')) <> '' AS is_install_task,
       f.file_id,
       left(regexp_replace(f.file_name COLLATE "C", U&'[\0001-\001F\007F-\009F]', ' ', 'g'), 128) AS file_name,
       rb.batch_id,
       rb.batch_number,
       rb.status AS batch_status,
       d.device_id,
       left(regexp_replace(d.name COLLATE "C", U&'[\0001-\001F\007F-\009F]', ' ', 'g'), 128) AS device_name,
       d.platform,
       CASE WHEN d.status IN ('online', 'offline', 'error', 'maintenance')
            THEN d.status ELSE 'unknown' END AS device_status,
       d.project_id,
       d.org_node_id,
       CASE WHEN rbd.status IN ('pending', 'ready', 'downloading', 'downloaded', 'installing',
                               'installed', 'download_failed', 'install_failed', 'cancelled',
                               'retrying', 'needs_attended') THEN rbd.status ELSE 'unknown' END AS outcome_status,
       CASE WHEN rbd.error_code IN ('NETWORK_ERROR', 'SERVER_ERROR', 'STORAGE_ERROR',
                                    'CHECKSUM_FAILED', 'INSTALL_ERROR', 'BUSINESS_ERROR')
            THEN rbd.error_code END AS error_code,
       rbd.retry_count,
       rbd.failed_at,
       rbd.installed_at,
       rbd.updated_at
FROM delivery.release_batch_devices AS rbd
JOIN delivery.release_batches AS rb ON rb.batch_id = rbd.batch_id
JOIN delivery.release_tasks AS rt ON rt.task_id = rb.task_id
JOIN reporting.device_current_v AS d ON d.device_id = rbd.device_id
LEFT JOIN delivery.files AS f ON f.file_id = rt.file_id AND f.file_id = rbd.file_id;

CREATE VIEW reporting.device_health_latest_v WITH (security_barrier = true) AS
SELECT d.device_id,
       left(regexp_replace(d.name COLLATE "C", U&'[\0001-\001F\007F-\009F]', ' ', 'g'), 128) AS device_name,
       d.platform,
       CASE WHEN d.status IN ('online', 'offline', 'error', 'maintenance')
            THEN d.status ELSE 'unknown' END AS device_status,
       d.last_heartbeat,
       latest.cpu_percent,
       latest.memory_percent,
       latest.disk_percent,
       latest.network_rx_bytes,
       latest.network_tx_bytes,
       latest.uptime_seconds,
       latest.received_at AS telemetry_received_at,
       latest.reported_at AS telemetry_reported_at,
       faults.open_fault_count
FROM reporting.device_current_v AS d
LEFT JOIN LATERAL (
    SELECT s.cpu_percent, s.memory_percent, s.disk_percent, s.network_rx_bytes,
           s.network_tx_bytes, s.uptime_seconds, s.received_at, s.reported_at
    FROM telemetry.device_telemetry_samples AS s
    WHERE s.device_id = d.device_id
    ORDER BY s.received_at DESC, s.id DESC
    LIMIT 1
) AS latest ON true
CROSS JOIN LATERAL (
    SELECT count(*) AS open_fault_count
    FROM telemetry.fault_logs AS fl
    WHERE fl.device_id = d.device_id AND fl.resolved = false
) AS faults;

CREATE VIEW reporting.device_fault_events_v WITH (security_barrier = true) AS
SELECT fl.id AS fault_id,
       d.device_id,
       left(regexp_replace(d.name COLLATE "C", U&'[\0001-\001F\007F-\009F]', ' ', 'g'), 128) AS device_name,
       d.platform,
       CASE WHEN d.status IN ('online', 'offline', 'error', 'maintenance')
            THEN d.status ELSE 'unknown' END AS device_status,
       CASE WHEN fl.type IN ('hardware', 'software', 'network', 'medicine_stock')
            THEN fl.type ELSE 'unknown' END AS fault_type,
       CASE WHEN fl.severity IN ('low', 'medium', 'high', 'critical')
            THEN fl.severity ELSE 'unknown' END AS severity,
       fl.resolved,
       fl.timestamp AS occurred_at,
       fl.resolved_at
FROM telemetry.fault_logs AS fl
JOIN reporting.device_current_v AS d ON d.device_id = fl.device_id;

REVOKE ALL ON reporting.delivery_device_outcomes_v, reporting.device_health_latest_v,
    reporting.device_fault_events_v FROM PUBLIC;
GRANT SELECT ON reporting.delivery_device_outcomes_v, reporting.device_health_latest_v,
    reporting.device_fault_events_v TO deviceops_app, deviceops_ro;

-- The trusted query compiler supplies the current principal's scope. Return
-- only the task visibility decision, keeping ACLs and the complete membership
-- evaluation in the same read-only snapshot as the subsequent projection.
CREATE FUNCTION reporting.jarvis_release_task_visible(uuid, boolean, text[], text[])
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog
BEGIN ATOMIC
    WITH grants AS (
        SELECT key, value FROM unnest($3, $4) AS g(key, value)
        WHERE key <> '' AND value IS NOT NULL
    )
    SELECT coalesce($2 IS NOT NULL AND cardinality($3) = cardinality($4)
        AND ($2 OR EXISTS (SELECT 1 FROM grants)) AND EXISTS (
        SELECT 1
        FROM delivery.release_tasks AS t
        LEFT JOIN delivery.files AS f ON f.file_id = t.file_id
        WHERE t.task_id = $1
          AND (t.file_id IS NULL OR CASE f.scope_mode
                WHEN 'legacy_global' THEN $2
                WHEN 'global_shared' THEN true
                WHEN 'restricted' THEN
                    ($2 OR EXISTS (
                        SELECT 1 FROM grants g WHERE g.key = f.scope_key AND g.value IN ('', f.scope_value)
                    )) AND EXISTS (
                        SELECT 1 FROM fleet.label_keys AS k WHERE k.key = f.scope_key AND k.kind = 'dimension'
                          AND (NOT k.controlled OR EXISTS (
                              SELECT 1 FROM fleet.label_values AS v WHERE v.key = k.key AND v.value = f.scope_value
                          ))
                    )
                ELSE false
              END)
          AND (($2 AND f.scope_mode IS DISTINCT FROM 'restricted') OR EXISTS (
              SELECT 1 FROM delivery.release_batches AS b
              JOIN delivery.release_batch_devices AS m ON m.batch_id = b.batch_id
              WHERE b.task_id = t.task_id
          ))
          -- Include every member of every batch, including seed batches.
          AND NOT EXISTS (
              SELECT 1
              FROM delivery.release_batches AS b
              JOIN delivery.release_batch_devices AS m ON m.batch_id = b.batch_id
              WHERE b.task_id = t.task_id AND (
                  (NOT $2 AND NOT EXISTS (
                      SELECT 1 FROM fleet.device_labels AS l
                      JOIN grants g ON g.key = l.key AND g.value IN ('', l.value)
                      WHERE l.device_id = m.device_id
                  )) OR (f.scope_mode = 'restricted' AND NOT EXISTS (
                      SELECT 1 FROM fleet.device_labels AS l
                      WHERE l.device_id = m.device_id AND l.key = f.scope_key AND l.value = f.scope_value
                  ))
              )
          )
    ), false);
END;

REVOKE ALL ON FUNCTION reporting.jarvis_release_task_visible(uuid, boolean, text[], text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reporting.jarvis_release_task_visible(uuid, boolean, text[], text[]) TO deviceops_app, deviceops_ro;

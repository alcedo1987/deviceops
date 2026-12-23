-- Live projections for read-only query authorization. Do not project fleet,
-- installation or account credentials into reporting.
CREATE VIEW reporting.device_scope_labels_v WITH (security_barrier = true) AS
SELECT device_id, key, value
FROM fleet.device_labels;

-- Record every matching project dimension as well as the leading contiguous
-- path. Native membership needs any dimension, even when no path was registered
-- or the first dimension is absent. A gap or duplicated dimension ends the path.
CREATE VIEW reporting.device_organization_memberships_v WITH (security_barrier = true) AS
WITH dimensions AS (
    SELECT DISTINCT ON (p.id, d.key)
           p.id AS project_id, d.key, d.ordinal
    FROM fleet.projects p
    CROSS JOIN LATERAL unnest(p.dimensions) WITH ORDINALITY AS d(key, ordinal)
    JOIN fleet.label_keys k ON k.key = d.key AND k.kind = 'dimension'
    ORDER BY p.id, d.key, d.ordinal
),
matches AS (
    SELECT l.device_id, d.project_id, l.key, l.value, d.ordinal,
           row_number() OVER (PARTITION BY l.device_id, d.project_id ORDER BY d.ordinal) AS position
    FROM dimensions d
    JOIN fleet.device_labels l ON l.key = d.key AND l.value <> ''
)
SELECT device_id, project_id,
       array_agg(key::text ORDER BY ordinal) AS matching_keys,
       array_agg(value::text ORDER BY ordinal) AS matching_values,
       coalesce(array_agg(key::text ORDER BY ordinal) FILTER (WHERE ordinal = position),
                '{}'::text[]) AS path_keys,
       coalesce(array_agg(value::text ORDER BY ordinal) FILTER (WHERE ordinal = position),
                '{}'::text[]) AS path_values
FROM matches
GROUP BY device_id, project_id;

-- Include project roots and dictionary-valid registered paths. Inferred paths
-- among the caller's eligible devices are handled by the query reader.
CREATE VIEW reporting.organization_paths_v WITH (security_barrier = true) AS
SELECT id AS project_id, display_name AS project_name, '{}'::text[] AS path_keys,
       '{}'::text[] AS path_values
FROM fleet.projects
UNION ALL
SELECT p.id, p.display_name, entries.path_keys, entries.path_values
FROM fleet.project_organization_paths r
JOIN fleet.projects p ON p.id = r.project_id
CROSS JOIN LATERAL (
    SELECT array_agg(path.pair->>'key' ORDER BY path.ordinal) AS path_keys,
           array_agg(path.pair->>'value' ORDER BY path.ordinal) AS path_values,
           count(DISTINCT path.pair->>'key') AS distinct_keys,
           count(*) FILTER (
               WHERE path.pair->>'key' = p.dimensions[path.ordinal::integer]
                 AND jsonb_typeof(path.pair->'key') = 'string'
                 AND jsonb_typeof(path.pair->'value') = 'string'
                 AND octet_length(path.pair->>'key') BETWEEN 1 AND 64
                 AND octet_length(path.pair->>'value') BETWEEN 1 AND 128
                 AND btrim(path.pair->>'key', U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000') <> ''
                 AND btrim(path.pair->>'value', U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000') <> ''
                 AND (path.pair->>'key') COLLATE "C" !~ U&'[\0001-\001F\007F-\009F]'
                 AND (path.pair->>'value') COLLATE "C" !~ U&'[\0001-\001F\007F-\009F]'
                 AND v.value IS NOT NULL
           ) AS valid_count
    FROM jsonb_array_elements(r.path) WITH ORDINALITY AS path(pair, ordinal)
    LEFT JOIN fleet.label_keys k ON k.key = path.pair->>'key' AND k.kind = 'dimension' AND k.controlled
    LEFT JOIN fleet.label_values v ON v.key = k.key AND v.value = path.pair->>'value'
) entries
WHERE entries.valid_count = jsonb_array_length(r.path)
  AND entries.distinct_keys = entries.valid_count
  AND entries.valid_count > 0;

-- Match OrganizationNodeID's ordered, compact Go JSON encoding. SQL's JSON
-- encoder already quotes strings. Go additionally escapes these five runes.
CREATE FUNCTION reporting.organization_node_id(project_id text, path_keys text[], path_values text[])
RETURNS text
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE SET search_path = pg_catalog
AS $node_id$
    SELECT encode(sha256(convert_to(
        replace(replace(replace(replace(replace(
            '{"project_id":' || to_json(project_id)::text || ',"path":[' ||
            coalesce(string_agg('{"key":' || to_json(path.key)::text || ',"value":' ||
                     to_json(path.value)::text || '}', ',' ORDER BY path.ordinal), '') || ']}',
            '&', '\u0026'), '<', '\u003c'), '>', '\u003e'), U&'\2028', '\u2028'), U&'\2029', '\u2029'),
        'UTF8')), 'hex')
    FROM unnest(path_keys, path_values) WITH ORDINALITY AS path(key, value, ordinal);
$node_id$;

REVOKE ALL ON reporting.device_scope_labels_v, reporting.device_organization_memberships_v,
    reporting.organization_paths_v FROM PUBLIC;
GRANT SELECT ON reporting.device_scope_labels_v, reporting.device_organization_memberships_v,
    reporting.organization_paths_v TO deviceops_app, deviceops_ro;
REVOKE ALL ON FUNCTION reporting.organization_node_id(text, text[], text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION reporting.organization_node_id(text, text[], text[]) TO deviceops_app, deviceops_ro;

-- Match capability.NormalizePlatform for Unicode whitespace and case without
-- relying on the database locale. Preserve the batch 0 projection contract.
CREATE OR REPLACE VIEW reporting.device_current_v WITH (security_barrier = true) AS
SELECT d.id AS device_id,
       d.name,
       CASE translate(btrim(d.platform, U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000'),
                      'ABCDEFGHIJKLMNOPQRSTUVWXYZİ', 'abcdefghijklmnopqrstuvwxyzi')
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

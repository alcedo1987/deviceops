# Super Seed runbook

Super Seed is enabled by labels plus the existing P2P policy layer. The server does not add a device role column and the device agent does not need a new protocol field.

## Policy import

Set `DATABASE_URL` in the environment for the intended test database before running these commands. Use the ready-to-import example:

```bash
./device-ctl p2p policy import --file docs/examples/super-seed-p2p-policy.yaml
```

The example selects `role=super_seed` and applies long seeding TTL, high upload bandwidth, explicit seeding, and higher upload peer count through the existing P2P snapshot fields.

## Bring one Super Seed online

1. Label the desktop or terminal that will stay onsite:

```bash
./device-ctl grouping label-set DEV-003 role super_seed --source manual --locked
```

If the release target is label-based, also ensure the seed has the same target labels as the release, for example:

```bash
./device-ctl grouping label-set DEV-003 site hospital-a --source manual
```

2. Import the Super Seed P2P policy:

```bash
./device-ctl p2p policy import --file docs/examples/super-seed-p2p-policy.yaml
```

3. Create a release whose target matches the seed label. The backend creates a dedicated `is_seed_batch=true` prefetch batch at release creation time and immediately pushes `download_ready` to the matched seed. Normal release batches and dashboards exclude the seed batch, while the seed batch remains queryable for readiness evidence.

```bash
./device-ctl release upload ./payload.bin \
  --server http://localhost:8080 \
  --name "super-seed-smoke" \
  --type apk \
  --target-type label \
  --target-value site=hospital-a
```

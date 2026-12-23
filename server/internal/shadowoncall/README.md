# P2-01 shadow on-call lab

The private runner accepts committed, normalized observations. Its scope configuration pins synthetic aliases, generations and label grants. The heartbeat source denotes an actual heartbeat receipt in the approved feed. The mixed DeviceOps last-activity field cannot satisfy that source. Supply telemetry and event observations from an approved source with receipt time. Legacy events without receipt time remain outside the active rule window.

The isolated runner uses the existing private Unix socket PostgreSQL contract, a loopback HTTP listener, and explicitly issued Dashboard sessions. Set `DEVICEOPS_LAB_SHADOW_ONCALL=1` in each participating process. The feature also requires a live database authority, which starts with a 24-hour expiry. These commands are for a disposable lab database.

- `lab-shadow-oncall init <private-root>` consumes a JSON array of bound scopes and creates the shadow authority.
- `lab-shadow-oncall collect <private-root> <scope>` accepts strict NDJSON on stdin. Every frame contains `tick`, `collectorGap`, and `observations`. Each scope starts at tick 0 and is advanced with consecutive 30-second logical ticks. A full frame can be repeated with its original digest. An empty frame still advances observation time.
- `lab-shadow-oncall serve <private-root> <port>` exposes the isolated Dashboard login, React assets, and shadow GET views on loopback. Authenticated browser users can read label-granted scope views. Existing API and share secrets carry other purposes and leave the shadow endpoint closed.
- `lab-shadow-oncall pause <private-root>` closes the shared authority. It serializes with collection and authenticated sends. Create a fresh private authority for another run.

The shadow collector has its own tables. The diagnostic reader queries the normalized diagnostic rows under the same frozen scope and target generation. One target can trigger at most one inspect read per five logical minutes. A scope permits ten reads per logical minute. A read can contribute up to 16 evidence rows and 4 KiB total for the episode evidence. Recovery health is counted as ignored at ingest and never enters the signal table.

The frozen replay uses the same rule projector as the transactional Postgres collector. Its JSON workload, independent expected onset list, and digest lock live in `testdata/p201/`. Run `go test -run TestP201FrozenReplay -v ./internal/shadowoncall` to recreate the per-site normalized stream hashes and evaluation.

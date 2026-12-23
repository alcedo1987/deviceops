# Jarvis business backend

The business API uses the main PostgreSQL store and the existing operations authority. It is enabled by the unified Dashboard on ordinary PostgreSQL-backed gateways. A gateway with the recovery lab mounted keeps the independent lab routes and authority. The current SPA's experiment routes still use the lab projection. The business capability and JSON APIs are separate contracts for the next UI integration.

## Authority

- Browser access uses exact same-origin routes and the current Dashboard login. Human Bearer clients use the same role and object checks. A share, a service credential and an IP or Basic compatibility identity cannot use this API.
- A device-bound object uses current device labels. Release review also checks the complete release task's scope. Global catalog trust, signing policy, observation rule configuration and Canary plan operations require a global human administrator.
- Recovery proposal, review and dispatch have separate transitions. Approval confirms the SHA-256 of stored original bytes and is attributed to the authenticated reviewer. Device execution evidence and health evidence have different meanings.
- Catalog signers are pinned by an administrator. Signatures bind the original bytes and a purpose-specific domain. A track's sequence high-water mark survives withdrawal. A withdrawn artifact cannot advance a plan.
- Shadow evaluation uses enumerated predicates and bounded evidence from the main store. It can create an observation and an operator can propose recovery. Neither operation authorizes device execution. An incident links records from the same device and applies the current scope when returning nested evidence.

## HTTP and storage

Use the prefix `/api/v1/ops/jarvis`. `GET /capabilities` reports available APIs and write permissions. The Go SPA response advertises `deviceops-jarvis-business` when the PostgreSQL APIs are enabled for the current session. Lists accept a bounded `offset` and return at most 100 entries.

| Module | Tables | Routes | Authority |
| --- | --- | --- | --- |
| Recovery | `jarvis_recovery_jobs`, `jarvis_recovery_dispatches` | `GET/POST /recovery`, `GET /recovery/{id}`, `GET /recovery/{id}/proposal`, `POST /recovery/{id}/approve`, `POST /recovery/{id}/dispatch`, `GET /recovery/{id}/execution`, `POST /recovery/{id}/health` | Device label scope. Operator or admin proposes, reads the original, approves, dispatches and submits independent health evidence. |
| Signed catalog | `jarvis_catalog_tracks`, `jarvis_catalog_signers`, `jarvis_catalog_entries` | `POST /catalog/signers`, `GET/POST /catalog`, `GET /catalog/{track}/{sequence}`, `GET /catalog/{track}/{sequence}/original`, `POST /catalog/{track}/{sequence}/withdraw` | Global human readers for metadata. Global admin for originals, signer enrollment, registration and withdrawal. |
| Canary review | `jarvis_canary_plans` | `GET/POST /canary`, `GET /canary/{id}`, `POST /canary/{id}/advance`, `GET /canary/{id}/evidence` | Reads check the release task, catalog files and frozen membership. Global admin creates and advances plans and can inspect original evidence. |
| Shadow Oncall | `jarvis_shadow_rules`, `jarvis_shadow_events` | `GET/POST /shadow/rules`, `PUT /shadow/rules/{id}`, `POST /shadow/evaluate`, `GET /shadow/events[/{id}]`, `POST /shadow/events/{id}/state`, `POST /shadow/events/{id}/recovery` | Global human readers for rule configuration and global admin to change it. Target reads are scoped; scoped operator or admin evaluates, changes state and proposes recovery. A project rule also requires a matching current project dimension and device label. |
| Multi-entry incidents | `jarvis_incidents` | `GET/POST /incidents`, `GET /incidents/{id}`, `PUT /incidents/{id}/links` | Current device scope, with operator or admin for writes. Canary evidence receives its own release and artifact scope check. |

## Evidence and workflow

- Submit a recovery action, target, reason and TTL to create a proposal. Approve with the SHA-256 of the original bytes. The server rehashes the original and verifies the target, action, expiry and ID under a row lock.
- Signed bodies use the field order of `JarvisManifest`, `JarvisWithdrawal` or `JarvisCanaryHealth` and Go's compact canonical JSON encoding. The `original` and `signature` fields are base64. Ed25519 signs the corresponding domain constant, including its NUL terminator, followed by the exact original bytes. Timestamp fields in signed bodies are Unix seconds. Artifacts must already exist in the official file catalog with the matching SHA-256.
- A Canary plan pins current and rollback artifacts, a non-seed batch and its complete target list. Moving to `OBSERVING` starts the evidence window. Moving to `PASSED` checks the plan revision and artifact high-water mark, refuses withdrawn entries, and requires scoped release results and fresh telemetry plus a signed health attestation. The observer key is distinct from the track's publisher keys. Review uses the existing release task as evidence. The normal release API owns dispatch.
- Shadow rules evaluate device activity, device status or unresolved high-severity alerts. Device activity includes ordinary reports and does not identify an independent heartbeat. An event can be resolved, or an actionable event can create a linked recovery proposal under the same scope.
- An incident carries a revision and at most one link to each evidence type. A links update replaces those links. Empty link fields clear them. The server checks all targets before committing and projects recent logs for the incident's device on detail reads.

## Controlled reboot transport

The approved production action is one reboot for one enrolled device. The fixed wire payload carries `force=false`; the existing platform executor applies its platform-specific scheduling behavior. A dedicated mutual TLS listener carries the existing `CommandStream` and `ReportCommandResult` messages. Legacy polling and push never see these commands.

Configure a normal PostgreSQL SPA gateway with `--jarvis-recovery-grpc-addr`, `--jarvis-recovery-tls-cert`, `--jarvis-recovery-tls-key` and `--jarvis-recovery-client-ca`. The device certificate must be issued by the configured device CA with exactly one URI SAN, `urn:deviceops:jarvis-device:<device-id>`. The TLS connection must also present the matching active enrollment token. Enabling the listener does not change the Dashboard reverse proxy or the normal gRPC listener. Lab gateways cannot enable it.

The desktop agent starts its recovery client when the service receives all four settings below.

- `DEVICE_AGENT_JARVIS_RECOVERY_ADDR` is the dedicated hostname and port.
- `DEVICE_AGENT_JARVIS_RECOVERY_CA_FILE` is the trusted server CA PEM.
- `DEVICE_AGENT_JARVIS_RECOVERY_CERT_FILE` is the device certificate chain PEM.
- `DEVICE_AGENT_JARVIS_RECOVERY_KEY_FILE` is the matching private key PEM, readable only by the service account.

`POST /recovery/{id}/dispatch` repeats the approved `proposal_sha256` and queues the single attempt. Reservation rechecks the dispatcher session, current device scope, capability and active enrollment. If a queue entry goes unclaimed, it expires within two minutes or at the proposal deadline, whichever comes first. The DB records `EFFECT_UNKNOWN` before any command bytes can leave the server. A lost connection or receipt cannot put the command back in the queue. The agent's positive receipt changes the state to `SCHEDULED`. A negative receipt records `FAILED`.

To verify recovery, register a distinct Ed25519 `observer` key under `jarvis-recovery`. Submit `JarvisRebootHealth` as the base64 `original` and `signature` pair. Use the domain `JarvisRecoveryHealthDomain`. The signed record binds proposal SHA, command ID, device ID, observer key ID, observation time, boot times, verdict and the external evidence SHA-256. The verifier checks the signature and time window. A healthy verdict requires independently observed boot time to advance beyond the reservation and the previous boot. This transition alone records `VERIFIED`. A heartbeat or scheduling receipt cannot verify health.

Keep an unknown operation open for reconciliation with an independent observer. A database point-in-time restore can rewind a reservation. Keep the recovery listener closed during restore and reconcile outstanding commands before reopening it.

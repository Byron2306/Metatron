# Security Controls Effectiveness Review

**Assessment date:** 2026-12-21  
**Scope:** SOAR, quarantine, VPN, MCP, post-quantum cryptography (PQC), ransomware controls, and named security-tool integrations.  
**Method:** Static source inspection, Compose wiring review, call-path tracing, and pure-Python telemetry unit tests in this checkout. This is not a deployed-environment validation, penetration test, or proof that configured external services are healthy. Docker, FastAPI and pytest are unavailable in this sandbox, so live Compose/API integration tests were not run.

## Executive assessment

Metatron contains substantial security-control code, and several integration adapters can execute real operations when properly configured. That is not equivalent to an active, effective defense stack. The clearest blockers are:

1. **SOAR had many modeled actions that claimed completion without external effects.** In this worktree, the ten identified placeholder response actions now return `unsupported` and fail the playbook step rather than claim a side effect. Governance-queued steps now remain `awaiting_approval`; gate failures fail closed. The approved governance executor contains real domain operations for some actions (for example IP blocking), but not every advertised SOAR action has a verified executor, and there is not yet a complete read-back/rollback workflow for every action.
2. **Direct integrations runtime launches previously synthesized governance approval.** This assessment found the routes passing `approved=True` and fabricated `integration-…-direct` identifiers. In the current worktree these fabricated contexts have been removed, and `run_runtime_tool` now checks governance before both server runs and agent queueing. Strict/production execution should therefore fail closed without a supplied context; the canonical governance executor remains the approved dispatch path (`backend/services/governance_executor.py:1411-1432`).
3. **PQC claims need careful qualification.** The standalone `backend/quantum_security.py` includes simulated primitive implementations. The separate `backend/services/quantum_security.py` uses liboqs where available; production-like startup now refuses its simulation fallback unless liboqs is available. Some usages are software integrity stamps, not hardware attestation. A library import or status label alone does not establish a deployed PQC-secured network channel.
4. **Quarantine and ransomware features are only partly automated.** Quarantine moves files and records metadata, but this worktree now explicitly marks scan/sandbox requests unavailable when no worker is wired. Ransomware protection’s background loop checks canary files; file/command safety checks remain callable logic, not demonstrated OS-level prevention hooks.
5. **VPN has real WireGuard commands and an iptables kill-switch implementation, but deployments may be externally managed, keys can fall back to invalid public-key derivation, and secret-bearing data is persisted in ordinary JSON/config files.** Actual service state and leak prevention need deployment testing.
6. **Named integrations are a mixture of actual local scans, log readers, service launchers, probes, data ingestion, and demo/simulation paths.** Catalog presence, “available” status, generated catalogs, archived jobs, and helper scripts do not demonstrate continuous telemetry collection or effective detections.

**Overall:** Treat the project as a collection of promising capabilities and operator-triggered adapters, not as a verified, continuously operating SOAR/EDR/NDR system. Establish a deployment inventory, route all actions through authoritative authorization, replace simulated effects with verified integrations, and instrument end-to-end tests before relying on protection claims.

## Hardening applied in the current worktree

Further hardening in this worktree removes fabricated runtime approvals, checks governance before server execution and agent queueing, fails unsupported SOAR actions instead of claiming success, preserves queued SOAR executions as awaiting approval, and fails closed when the outbound gate is unavailable. Quarantine scan/sandbox requests explicitly report unavailable without workers; VPN placeholder key derivation is rejected and its JSON peer store is chmodded `0600`; production-like startup refuses PQC simulation without liboqs; and permissive runtime-user/public-catalog defaults are off. In addition, Compose now mounts Falco/osquery logs and YARA/ClamAV staging into the backend, disables osquery demo mode by default, and stages/validates Suricata rules before atomic promotion. New sensor endpoints report log freshness and container states; a background collector normalizes and deduplicates Suricata, Falco, Zeek and osquery events into MongoDB and groups related events into incident buckets. ClamAV scans use the configured ClamAV daemon over INSTREAM, restricted to a mounted staging root with per-file and total scan limits. These changes improve actual telemetry wiring and reduce false assurance, but deployment-level sensor verification and complete response adapters remain outstanding.

## Findings by subsystem

### 1. SOAR: orchestration exists; many response effects are simulated

`SOAREngine.execute_playbook` iterates through configured steps, calls `_execute_action`, records results, updates execution status, and writes archives (`backend/soar_engine.py:1408-1567`). This provides an orchestration and record-keeping framework. Some high-impact action types pass through an outbound gate first (`:1594-1645`), but a gate approval is not itself execution of a host or SaaS operation.

Earlier versions returned success-shaped statuses for these actions. In the current worktree the listed ten placeholder response actions are intercepted and return `unsupported`, which is treated as a failed step. Other deception/containment branches still need review for equivalent simulation semantics. High-impact actions that reach the outbound gate can be queued; the execution is now represented as `awaiting_approval` rather than `completed`. Some canonical governance operations (such as `response_block_ip`) have real executors, but the full path and effect verification still require integration tests.

The `/trigger` route requires an authenticated user but accepts an event and runs matching playbooks (`backend/routers/soar.py:211-225`). The authenticated MITRE response route calls `execute_playbook` (`:197-205`). Authentication is useful, but the direct route does not, by itself, prove a per-action policy approval or external effect. `execute_playbook` archives the output and trace; generated archives prove code recorded an execution, not that a response occurred.

**Effectiveness verdict:** Useful as a playbook runner and evidence scaffold. Not reliable as automated response until each action has a real integration, checks success from that integration, handles partial failure, and reports `completed` only after verifying the side effect.

### 2. Quarantine: file movement is real; sandbox/scanning pipeline is not established end-to-end

`quarantine_file` checks existence, hashes the file, detects type, moves it into the quarantine directory and changes its mode to `0400` (`backend/quarantine.py:295-343`). This is a real local filesystem action when invoked, subject to runtime permissions, filesystem behavior, and path safety. State/index persistence and evidence chain handling should still be validated under concurrent and failure conditions.

The sandbox coroutine previously only set `entry.metadata["sandbox_requested"] = True`; it now sets `sandbox_status=unavailable` and an explanatory error, and scanning similarly reports unavailable instead of advancing to a false `scanning` stage (`backend/quarantine.py:762-790`). This is truthful state, not a connected worker. The SOAR `QUARANTINE_FILE` placeholder now fails unsupported rather than creating an in-memory record and implying a file was moved.

The quarantine router protects list, restore, delete and demo-ingest endpoints with `get_current_user` (`backend/routers/quarantine.py:30-94`). The viewed code does not impose a separate admin/approval role on restore/delete. Demo ingest creates a metadata record, not an actual quarantined file. Production policy should define least-privilege restore/delete, preserve chain of custody, prevent symlink/path races, and verify actual scanner/detonator results.

**Effectiveness verdict:** Real local file move and metadata management exist. Automated scanning/detonation and high-assurance quarantine lifecycle are not demonstrated; SOAR integration currently overstates the connection.

### 3. VPN: WireGuard support is conditional and secrets require hardening

The manager can invoke `wg`, write a config, and use `wg-quick` unless configuration marks the service as externally managed (`backend/vpn_integration.py:243-287, 479-527`; external-management branch at `:481-490`). Therefore source code alone cannot establish that this deployment has an active tunnel.

Key generation first invokes `wg genkey`/`wg pubkey`. If `wg` is missing, the current code now refuses to generate a placeholder public key rather than returning a hash that is not Curve25519 derivation (`:114-147`). The private peer key and preshared key are fields in peer records and are written into `server_config.json` (`:199-210, 309-323`); the JSON store is now chmodded `0600`, though secret minimization, atomic writes and deployment permissions still merit review. The actual WireGuard interface config is chmod `0600`, but a readable copy is deliberately written with mode `0640` (`:270-285`). Access to that directory/group is security-critical.

The kill switch adds host `iptables` OUTPUT rules (`:539-615`); the inspected code collects subprocess return codes only indirectly and marks `enabled=True` after communicating, without establishing each rule actually installed or survives reboot. Its in-memory status is not proof of the machine’s firewall state. Test DNS/IPv6, existing firewall rules, reconnect/reboot, rollback, external VPN management, and command privileges on the target host.

Agent-authenticated status/clients/peers are filtered by agent identity, and own-peer config access is checked (`backend/routers/vpn.py:58-87, 147-156`). Peer creation requires the agent’s own name (`:134-145`); administrative lifecycle routes use permissions. These are useful boundaries, but validate agent identity binding and peer identifier uniqueness in the actual auth implementation.

**Effectiveness verdict:** Potentially operational as a locally managed WireGuard feature, but not safe to assume enabled or leak-proof. Disable the fallback; protect persisted secrets; make firewall-state verification and deployment ownership explicit.

### 4. MCP: capability checks exist, but critical path mismatch and integrations

The MCP message handler verifies a message signature and dispatches tool requests (`backend/services/mcp_server.py:1603-1622`). Tool requests require an active token bound to source and tool, expected audience/action, object-shaped params, a target bound to token scope, and token validation (`:1624-1663`). Requests for tools requiring `trusted` or `degraded` trust state fail closed because the protocol path has no authoritative attestation lookup (`:1665-1668`). Missing handlers fail unless explicit lab simulation is enabled (`:1689-1728`). Those are meaningful fail-closed controls.

However, registered schemas advertise `required_scopes`, `rate_limit`, and input schemas (for example `:241-323`), while the shown `_handle_tool_request` path does not enforce those schema fields or a rate limit. More importantly, SOAR `_execute_via_mcp` calls `mcp_instance.execute_tool(...)` (`backend/soar_engine.py:2204-2244`), but `backend/services/mcp_server.py` exposes message-based `handle_message`; no `execute_tool` definition was found in the MCP server. This mismatch is caught and returned as a failed result. Thus SOAR’s deception route is not shown to successfully reach the hardened message-request flow; it must not be counted as working MCP defense. A second top-level `backend/mcp_server.py` may be imported by the SOAR helper; inspect its behavior and package resolution in deployment before asserting precisely which implementation is loaded.

The MCP capability and trust behavior is not equivalent to broad production readiness: ensure stable signing-key management, schema validation, scope/rate enforcement, authoritative attestation, replay protection, and a single unambiguous server import path. Also ensure any nested result error is propagated rather than wrapped as a successful outer `completed` response.

**Effectiveness verdict:** A guarded message protocol exists, with fail-closed trust checks. Runtime use by SOAR is currently questionable due to interface/import mismatch; several advertised controls are not enforced on the inspected request path.

### 5. PQC: explicit simulation paths make production claims unsafe

`backend/quantum_security.py` implements simulated Kyber, Dilithium and SPHINCS+ behavior; the SPHINCS+ verifier returns `True` for any signature of the expected length (`:392-415`). Treat these classes as demonstrations, not cryptography.

There is also `backend/services/quantum_security.py`, a separate service. It imports liboqs/pqcrypto opportunistically and chooses simulation if neither is available (`:26-42, 101-120`). This service is used in some integrity/signature paths such as world-manifold snapshots, notation tokens, governance epochs, and OS enforcement (source references verified by search). That is not evidence of a PQC-secured TLS session or network transport. Its own code describes software integrity stamps as not hardware attestation (`:704-710`). Confirm algorithm selection, library version, key persistence, verification behavior and configuration in each deployment; do not label the service “production PQC” merely because it has an optional production backend.

**Effectiveness verdict:** Some software-signing workflows are wired to a service with optional PQC backends; simulation fallback and separate placeholder primitives preclude an unqualified “PQC protected” claim. Pin and require a vetted implementation in production, and fail closed if unavailable.

### 6. Ransomware protection: canary polling, not demonstrated full EDR prevention

`start_protection` optionally deploys canaries, starts shadow-copy monitoring, and launches a background thread (`backend/ransomware_protection.py:1122-1146`). The loop checks canaries every 30 seconds and logs a critical alert if a trigger is seen (`:1148-1160`). The router also offers manual canary checking and separately attempts deception-engine notification (`backend/routers/ransomware.py:67-101`).

`check_command_safety` and `check_file_access` are implemented methods, but a repository search found no callers outside their module; that means no discovered automatic OS/process hook in this checkout, not proof no external agent calls them. A canary polling loop is detection with latency, not prevention of encryption. Verify per-host deployment, permissions against attacker writes, callback-to-incident wiring, process telemetry, backup restore tests, and alert delivery. Distinguish configured auto-kill defaults from an actual response integration.

**Effectiveness verdict:** Canary and monitoring logic can run when explicitly started. The source does not demonstrate continuous filesystem event monitoring or enforced process blocking across endpoints.

### 7. Named security tools: adapter capability is not installed, scheduled coverage

The `SUPPORTED_RUNTIME_TOOLS` set includes Amass, Arkime, BloodHound, SpiderFoot, Velociraptor, PurpleSharp, Sigma, Atomic, Falco, YARA, Suricata, Trivy, Cuckoo, osquery, Zeek and ClamAV (`backend/integrations_manager.py:35-52`). `run_runtime_tool` routes these to explicit wrappers (`:1583-1682`). This is a real operator/runtime interface, but the observed application call sites are the integrations HTTP router and canonical governance executor; no general continuous sensor orchestration was established by this review.

| Tool | What the inspected adapter does | Effectiveness limitation |
|---|---|---|
| **Suricata** | Reads recent JSON alert records and counts alerts from configured/default EVE and stats paths (`integrations_manager.py:1172-1208`). | It does not configure or launch Suricata here. Depends on an independently running sensor and mounted, current logs. |
| **Falco** | Gets alert/escape-attempt data and runtime status via `container_security` (`:1147-1169`). | Runtime detection depends on Falco/container-security setup outside this adapter. |
| **YARA** | Executes recursive scans with a local YARA binary or Docker fallback; reports matches/output (`:1211-1300`). | Rules and target paths must exist and be trusted. Docker fallback pulls/uses an image and installs YARA at run time; no scheduled scan/auto-remediation established. |
| **ClamAV** | Executes recursive local scan or a ClamAV Docker container (`:1410-1450`). | On-demand scan, not demonstrated upload/endpoint scanning. Container path is mounted read-only; availability and signature freshness need checks. |
| **Trivy** | Delegates image scans/stats to `container_security` (`:1122-1144`). | Requires working container inventory/runtime; this wrapper is not evidence of continuous image admission enforcement. |
| **osquery** | Routes live query, query listing/results/stats to `osquery_fleet` (`:1303-1327`). Fleet credentials enable API calls; local result logs are parsed/ingested. If credentials/log are absent, demo mode can provide simulated Fleet output (`backend/osquery_fleet.py:13-18, 95-125`). | A generated query catalog is data, not collected telemetry. Verify explicit demo-mode labeling in API outputs and ensure production does not silently use demo responses. |
| **Zeek** | Reads local `conn`, `dns`, `notice` and other log files (`integrations_manager.py:1330-1367`). | Does not launch/attach a network sensor. Effectiveness depends on external capture, log rotation and file access. |
| **Velociraptor** | Pulls a `latest` image and runs a one-shot version command, writing output artifact (`:673-761`). | Despite the `collection_name` parameter, observed action is `version`; no endpoint collection occurs. Pin image digest/version. |
| **Arkime** | Can parse/ingest an export file, probe status, or start a Docker service (`:904-943`). | Starting a service is not packet capture or useful data ingestion; probe is not health validation of a full pipeline. |
| **BloodHound** | Can parse/ingest an export, probe status, or start a Docker service (`:946-985`). | Does not itself collect directory graph data in the observed wrapper. Requires a separately generated, current export and configured backend. |
| **Cuckoo** | Calls sandbox service methods to submit file/URL and fetch task/report/status (`:1370-1407`). | Stronger operational path than a marker, but actual analysis depends on configured Cuckoo service and isolation; validate in a safe lab. |

Integration endpoints are protected by user/machine auth, but by default `INTEGRATIONS_ALLOW_ANY_AUTH_USER` is permissive and public runtime catalog reads are allowed (`backend/routers/integrations.py:205-228`). More critically, direct runtime execution fabricates an approved governance context as noted above. Lock these defaults down in production and remove the direct approval construction.

Unified-agent integration scripts exist, but their presence does not prove the agent schedules or invokes them. Verify agent command dispatch, supported tool mapping, signed job/result flow and actual telemetry returned for each tool.

## Priority remediation and validation plan

### P0 — Before relying on production response
1. Remove fabricated `approved=True` governance contexts from direct runtime endpoints and `run_runtime_tool` defaults. Require canonical decision/queue context, verify identity/target/action binding, and reject missing context.
2. Change SOAR actions to call real integrations or return explicit `simulated`/`planned`/`queued` statuses. For high-impact actions, require approval and external success confirmation before reporting completion. Ensure errors inside MCP calls propagate.
3. Fix MCP dispatch so SOAR calls the same message/capability enforcement path; remove duplicate/ambiguous imports. Enforce required scopes, input schema and rate limits; test replay and trust-state failures.
4. Reject VPN key generation when `wg`/valid Curve25519 derivation is unavailable. Restrict JSON and readable config permissions, avoid persisting unnecessary peer private keys, and test key rotation and kill-switch firewall state.
5. Make production PQC mode explicit and fail startup or signing closed if a vetted backend is missing. Remove or clearly segregate toy simulation classes from production import paths.

### P1 — Close detection and evidence gaps
6. Wire quarantine scanning and sandbox requests to actual workers; persist results and verify file contents/hash/chain of custody. Add least-privilege approvals for restore and delete.
7. Connect ransomware controls to actual endpoint event hooks or state the limited polling scope in product status; implement tested alert escalation and recovery verification.
8. For each advertised integration, expose separate `installed`, `configured`, `connected`, `collecting`, `last_success`, and `data_freshness` states. Avoid treating binary presence, container launch, static file existence or demo response as operational coverage.
9. Add deployment contract checks (mounts, credentials, sensor heartbeat, rules/signature freshness) and make demo/simulation mode impossible to mistake for production data.

### P2 — Evidence-oriented testing
10. Add integration tests that assert actual firewall state, process termination, endpoint command dispatch, alert receipt, sandbox submission/report, and VPN leak behavior—not just return values or persisted archives.
11. Test failure modes: unavailable tools, invalid keys, stale/missing logs, empty rules, queue retries, process restart, concurrent quarantine operations, path/symlink attacks and partial firewall rule installation.
12. Maintain a per-deployment evidence report with tool versions, configuration, last successful sensor event, coverage, and test dates. Reassess after deployment changes.

## Confidence and limits

High confidence in the source-level findings cited above. Low confidence about what is active in any particular deployment: deployment manifests, environment variables, host privileges, mounted data, external service health, feature flags, and actual agent fleet were not inspected or exercised here. The Python test/router runtime could not be exercised in this environment because FastAPI is not installed. This report therefore evaluates implementation and call paths—not live operational effectiveness or security certification.

# Detection, graph, deception, and validation review

**Scope:** targeted review of Seraph AATL, CCE, AATR, world model/manifold, threat hunting/correlation, ML feature/graph risk, honey tokens, attack paths, ATT&CK integration, and TVR evidence generation. This review uses the checked-out source and named upstream repository documentation. It is not a complete audit or benchmark.

## Pipeline overview

CLI/agent telemetry and network/deception events feed AATL/CCE, hunting and correlation. Threat-intelligence matches and ATT&CK mappings enrich detections. WorldModel/WorldManifold and attack-path analysis represent entities and relationships, while ML feature/graph-risk modules are intended to aggregate context. Honey-token and honeypot access generates high-priority signals. TVRs combine execution, telemetry, analytic, correlation, response, reproducibility and review evidence into technique-level validation records and coverage summaries.

## Findings by subsystem

### AATL / CCE / AATR

- **AATL false-trust bypass (fixed):** `_is_trusted_ai_source` trusted substring matches in caller-supplied process names, parent process, source labels and user-agent values; `process_cli_event` then returned without threat analysis. A client could label hostile telemetry as `cursor`, `claude`, or `seraph` to suppress analysis. It now returns untrusted until verified source attestation exists. This favors detection completeness over trusting spoofable labels.
- **Agent identity is not established at event ingestion (remaining):** `/api/cli/event` requires a user JWT but accepts arbitrary host/session IDs and claimed process context. Human API authentication is not equivalent to an enrolled endpoint's signing identity. Add device credentials, signed event envelopes, monotonic sequence/replay protection, bounded timestamps, and bind the authenticated principal to permitted host IDs.
- **CCE's deduplication/cooldown state is in-process only (remaining):** `_analyzed_sessions` prevents duplicate analysis only within a worker instance and for a short cooldown. Multiple workers can process the same session; add distributed claims and event-window IDs.
- **AATR is a curated behavior registry, not current threat proof (remaining):** its defensive indicators and source lists are useful knowledge but need source verification, reviewed timestamps, confidence, version, and deprecation lifecycle before they influence enforcement.

**Wazuh comparison:** Wazuh's agent/manager model highlights the missing enrollment, health, configuration versioning, and secure forwarding lifecycle. Endpoint telemetry should be attributable to an enrolled device and policy version, not only a logged-in web account.

### World graph / world model / manifold

- **Strengths:** `WorldModelService` models typed entities/edges and computes attack-path and graph metrics; `WorldManifoldService` fuses formation, runtime, resonance, quorum and kernel lineage into a versioned hash/snapshot. These provide useful context binding for governed actions.
- **Graph risk module was a stub (implemented in this turn):** `backend/ml/graph_risk.py` now accepts a documented canonical node/edge mapping and computes shortest distance to crown jewels, normalized degree centrality, and connected-component blast radius. The result is explicitly a topology-derived hypothesis, not proof of compromise; production use still needs provenance-rich tenant-scoped graph inputs and weighting by edge confidence.
- **World manifold current hash omits some dynamic domains and uses stringified state:** ensure snapshots bind to the relevant tenant/domain assets, detection state, threat-intel version and graph-edge digest. Never use a hash of partial constitutional metadata as proof that the full operational world state is unchanged.
- **Asset/edge provenance and tenant scoping need end-to-end checks:** graph nodes should preserve source, observed time, confidence, identity and expiry, and graph queries should not traverse across tenants.

**OpenCTI / Security Onion comparison:** OpenCTI's linked STIX entities and source/confidence/validity fields are a model for enriched, traceable graph facts. Security Onion's network metadata/PCAP and Wazuh's host telemetry are valuable only when linked with explicit sensor identity and time-quality. Seraph should keep graph relationships evidence-backed and distinguish observed from inferred edges.

### Threat hunting / correlation / attack paths

- **Strengths:** hunting has a sizable Sigma-like rule corpus; correlation enriches with intelligence, historical context, signals, attribution, kill-chain and mitigations; attack-path analysis identifies crown jewels, entry points, choke points, blast radius and remediation priorities.
- **Correlation auto-actions are a high-risk junction:** `_execute_auto_actions` must not treat IOC matches or heuristic attribution as sufficient authorization. Verify every auto-action re-enters governed dispatch with explicit evidence, independent policy decision, idempotency key, and impact-specific approval. Confidence/attribution should be explainable evidence, not a direct command.
- **Attribution and path scores are hypothesis generators:** ensure graph inputs are bounded and validated, cycles/depth are constrained, and outputs report assumptions, source timestamps and uncertainty. A modeled attack path is not proof the path is exploitable.
- **Threat-hunting matches need rule provenance and test quality:** store rule ID/version/source, backend data source, query window, result IDs, and false-positive assessment. Imported Sigma content should be linted and tested before promotion.

**Security Onion / Shuffle / OPA comparison:** Security Onion supplies integrated analyst evidence and search; Shuffle supplies reusable workflow composition; OPA supplies deterministic policy decisions. Seraph can connect these strengths by turning a hunting match into a provenance-rich case/workflow, with OPA-like authorization before response rather than coupling correlation to automatic action.

### ML feature store and graph risk

- `FeatureStore` upserts arbitrary feature dictionaries by key with no schema/version, feature timestamp, provenance, retention or tenant constraint. This risks stale/mixed features and untraceable model inputs.
- `graph_risk.py` is placeholder behavior, not implemented graph analytics. Do not claim centrality/trust-propagation coverage until real algorithms and tests exist.
- Add feature schema versions, source-event IDs, extraction code/model version, freshness, tenant key, and immutable evaluation snapshots. Monitor data drift and keep model scores advisory; policy must remain deterministic and separate.

### Honey tokens / honeypots / canary

- **Honey-token value disclosure (fixed):** `HoneyTokenManager.get_token()` returned the raw token value; the router exposed it to any logged-in user. It now redacts by default; the list endpoint allows live values only to admin, while create/delete/toggle require `manage_honeypots`.
- **Sample token lifecycle (remaining):** sample tokens are generated in memory at import and may not be persisted consistently; keys can change on restart and DB-loaded tokens are not clearly reconciled. Use explicit deployment-time token creation, secret-manager storage, safe provisioning, rotation, and auditable delivery to decoy hosts.
- **Honeypot interaction spoofing (remaining):** the honeypot interaction endpoint accepts source IP, action and context from request input without sensor signature; it can generate fake high-severity cases. Add per-sensor credentials/signatures and replay protection; treat unsigned inputs as untrusted observations.
- **OpenCanary/T-Pot strengths:** modular protocol sensors, low-friction deployment, multi-sensor coverage and deployment/port/egress discipline. Seraph's deception engine should use isolated sensor workloads, separate management/collection planes, explicit egress deny-by-default, and never expose real secrets or production routes in decoy content.

### MITRE and TVRs

- **TVR strength:** `evidence_bundle.py` derives scores/certification from execution, telemetry, direct analytic, repeatability, baseline false positives and review evidence. Coverage is derived from TVRs rather than a hand-entered total—much better than claiming simple rule-count coverage.
- **Versioning gap:** the local MITRE catalog has configurable/static fallback totals. ATT&CK data needs a pinned release identifier, source bundle digest, object IDs and deprecation/supersession treatment attached to each TVR and report.
- **Evidence integrity gap:** TVR persistence writes `hashes.json`, which detects later changes only if hashes themselves are anchored in a signed/append-only system. Hash the complete canonical bundle, sign the manifest with an independently protected key, record execution environment and source event identities, and verify signatures when reading/generating coverage.
- **Scoring trust boundary:** `score_tvr_record` and `certify_tvr_record` consume record fields such as `real_execution`, `matched`, review class and witness counts. These must be derived from verified evidence adapters, not accepted from a caller-authored JSON record. Certification labels should expose provenance and distinguish observed, simulated, inherited, and deductive evidence.
- **MITRE integration:** exact versioned ATT&CK collections/indexes from the MITRE repository make reproducible updates possible. Validate technique IDs and parent/sub-technique relationships against the pinned bundle, and report coverage against that release only.

## Changes made in this turn

- Removed AATL's spoofable process/source/user-agent trust bypass. Every event is analyzed until cryptographically verified provenance is integrated.
- Honey-token lookup now masks raw values by default; only admins can request unmasked values, and token mutation routes require honeypot-management permission.
- Added a regression test for AATL spoof-label handling and honey-token default redaction.
- Replaced the ML graph-risk placeholders with deterministic mapping-based BFS distance, degree centrality, and connected-component propagation, with tests. These functions are advisory and require confidence/provenance-aware graph edges before policy use.

## Priority implementation sequence

1. Enroll/sign endpoint and deception sensors; bind host IDs and events to device identity and protect against replay.
2. Implement distributed CCE and governance execution claims/idempotency.
3. Wire the implemented ML graph-risk functions to the canonical tenant-scoped world graph, with provenance/confidence-aware edge eligibility and bounded traversal.
4. Pin ATT&CK bundle versions; sign and verify TVR manifests/evidence roots; derive all certificate inputs from verified evidence.
5. Make correlation-to-SOAR execution pass through one policy/approval enforcement point.
6. Enforce deception/honeypot isolation, outbound restrictions, sensor health and secret lifecycle.
7. Add integration tests that prove spoofed agent metadata, stale intel, inferred graph edges and simulated TVRs cannot trigger production response or inflate verified coverage.

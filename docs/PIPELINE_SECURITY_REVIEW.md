# Pipeline review: deception, governance, Triune, threat intel, and VNS

**Review scope:** inspection of the live Seraph source in this checkout, the connected route/service paths, and the upstream README/project documentation for the eight requested GitHub repositories. This is a targeted source review, not a complete audit of every route, full upstream source tree, or running deployment. Reference sources: [Security Onion](https://github.com/Security-Onion-Solutions/securityonion), [OpenCanary](https://github.com/thinkst/opencanary), [T-Pot](https://github.com/telekom-security/tpotce), [OpenCTI](https://github.com/OpenCTI-Platform/opencti), [ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data), [Shuffle](https://github.com/Shuffle/Shuffle), [OPA](https://github.com/open-policy-agent/opa), [Wazuh](https://github.com/wazuh/wazuh).

## Pipeline map

Seraph's relevant data/control path is approximately:

1. Network events enter through Zeek log ingestion, VNS write endpoints, deception assessment/decoy endpoints, endpoint telemetry, or threat-intelligence feed pulls.
2. Deception scoring and VNS correlation produce signals; threat-intel lookups enrich those signals.
3. World events, harmonic state, and Polyphonic context flow through Triune and governed dispatch. Governed dispatch binds commands to governance epochs, world-state hashes, notation tokens, and capability leases.
4. Governance authority approves/denies decisions; GovernanceExecutor checks constitutional state and harmonic obligations before routing tool/runtime work.
5. MCP/enterprise tool gateways, endpoint commands, SOAR, deception controls, and agents carry out effects; event/ledger/evidence paths persist results.

The strongest Seraph design choice is the presence of several explicit boundary objects—decision records, action/target digests, leases, notation tokens, evidence events and runtime guardrails. The principal challenge is keeping each fact authoritative across every boundary; untrusted request payload fields must never substitute for server-derived identity, attestation, approval, or provenance.

## Component findings

### Deception engine and authority

**Strengths:** multi-signal scoring; bounded event buffers; separate deception authority/policy service; payload authorization and recorded execution outcomes for disinformation; the newer service checks secret material and sensitive paths before allowing synthetic content. This is directionally stronger than a bare honeypot daemon because it considers harm and execution provenance.

**Gaps found:**
- The deception router exposed several sensitive endpoints without authentication: allowlist/blocklist mutation, campaign/event/fingerprint data, forced Mystique adaptation, risk assessment, and decoy interactions. An unauthenticated caller could alter block/allow decisions or pollute operational telemetry. The control endpoints are now permission-gated; assessment and decoy mutation endpoints require authentication; sensitive blocklist reads require authentication.
- `/deception/assess` accepted caller-supplied behavior flags and session IDs, then could directly call `apply_ai_trust_degradation`, revoking capability tokens. That made request data an authority for credential revocation. The direct revocation was removed; revocation must be a separately attested and governed action.
- The engine's rate limiter allocates per-IP and per-IP+path token buckets. Cleanup is periodic, but key cardinality can grow between runs under high-cardinality source/path traffic. Bound bucket count/eviction and cap normalized path length.
- The core deception engine's data structures and scoring are process-local; campaign/blocklist state across replicas and restart behavior need explicit shared persistence and consistency semantics. A sensor event should not itself be a containment authorization.

**Reference lessons:** OpenCanary's modular lightweight service boundary is a good model for sensors; T-Pot's explicit deployment/port planning and distributed sensor roles are useful operational practices. Seraph should keep sensors minimally privileged and isolated, attach sensor/config version and trusted transport provenance to each event, and route containment through OPA-like policy/governance rather than letting a probe result directly mutate access.

### Governance and execution

**Strengths:** governed dispatch binds action and target digests, leases, epochs, notation tokens, world-state hashes, and harmonics; executor revalidates notation and constitutional state; execution results are audited and emitted as world events. This is materially more structured than a generic SOAR runner.

**Gaps / verification targets:**
- `process_approved_decisions` queries approved records and calls `_execute_decision`; the query does not visibly claim a decision atomically before side effects. In a multi-worker deployment or concurrent manual `/executor/run-once`, two executors may select the same record. Verify idempotency at the actual integration tool and add a compare-and-set execution lease/claim plus stale-claim recovery before scaling workers.
- Governance authority reads a decision and performs substantial validation before updating it; status transitions and queue writes need atomic conditional updates (pending→approved/denied) and consistent handling when a second approver races. Approval identity should be immutable and distinct-person requirements enforced at authority boundary.
- Several exception paths log then continue/defer. Explicitly classify which telemetry failures are safety-vetoes versus best-effort diagnostics; never fail open for policy, attestation, notation, or action-target binding.
- Governance `development` override paths must remain impossible in production-like modes, and all runtime deployments should attest their environment/configuration.

**Reference lessons:** OPA's central, deterministic query/decision boundary is a strong complement to Seraph's rich stateful governance objects. Make policy decisions independently testable and explainable, and ensure every execution adapter consumes the same decision contract. Shuffle contributes composable workflow building blocks, but Seraph's steps should carry bounded credentials, idempotency keys, deadlines, and approval evidence end-to-end.

### Triune

**Strengths:** deterministic diagnostic classification and schema routing, bounded world-state snapshots, explicit release/verification conditions, and named hard-veto routes. This is useful as a reasoning/mediation layer without allowing model weights to directly set policy.

**Important boundary:** `TriuneOrchestrator.handle_world_change` returns `ALLOW_WITH_SCHEMA` for the normal non-veto path, with `harmony_score: 1.0`; its normal path is schema routing, not a multi-party authorization vote. It should not be treated as execution approval. The governance authority and executor remain the action control plane. Keep this semantic separation explicit in API names, logs, and downstream consumers.

**Reference lessons:** OPA suggests separating advice from an authoritative decision; Security Onion suggests making the analyst's supporting telemetry and evidence visible. Triune's output should carry source/evidence references, confidence, policy epoch, and an explicit `non_authoritative_advice`/`hard_veto` contract rather than a generic grant label that downstream code could mistake for permission.

### Threat intelligence

**Strengths:** several well-known feed families; typed IOC categories; a threat-match response and audit logging; an explicit opt-in `AUTO_BLOCK_HIGH_CONFIDENCE` configuration defaulting off.

**Gaps:**
- Indicators are largely represented as mutable values in feed-specific sets/dictionaries. Source is captured, but there is no consistent object lifecycle for valid-from/valid-until, confidence decay, STIX markings, bundle/release identifier, ingestion digest, or revocation/tombstone.
- `check_indicator` caches positive matches without an expiry/size policy, and feed caches can remain stale if update fails. Alerting and block decisions need freshness and source-health metadata, not just a match bit.
- Feed refresh gathers errors as results but records the update as though all feeds were updated; health should be per-feed success/failure and last-good age.
- User input size/type validation and bulk limits are weak at the API schema boundary; cap string lengths, list sizes and lookup rate before work/cache allocation.

**Reference lessons:** OpenCTI's STIX 2.1 knowledge graph preserves relationships, markings, source and first/last-seen context. ATT&CK's versioned collections/index provide reproducibility. Seraph should ingest pinned, validated STIX bundles, store object IDs/version/markings/provenance, expire/decay indicators explicitly, and report coverage against a pinned ATT&CK release. Do not equate ATT&CK mapping breadth with detection efficacy.

### VNS

**Strengths:** Zeek conn/dns ingestion with tail limits, deduplication rings, bounded flow/DNS/beacon buffers, persisted reconciliation hashes, canary hooks, and endpoint/network discrepancy analysis. This aligns with Security Onion's value in network metadata and full packet/telemetry visibility, and can complement Wazuh-style endpoint telemetry.

**Gaps found:**
- `_get_zone` used IPv4-only `inet_aton` and string-prefix checks; IPv6 was classified unknown, and `_get_direction` could call unknown-endpoint traffic lateral. VNS now uses `ipaddress` for IPv4/IPv6, adds an explicit unknown direction, and validates flow addresses, ports, protocol and counters.
- Canary matching used substring containment for domains, creating false positives; now it uses DNS label boundaries. DNS source/answer IPs and names are validated and normalized.
- VNS write endpoints accept authenticated input, but are telemetry ingestion endpoints, not proof of sensor identity. Authenticated user input can still forge a network flow. Production ingestion should require signed agent/sensor identity and record source transport, sensor ID, sequence/replay protection, and event provenance.
- Beacon detection is a basic interval/jitter heuristic and can be influenced by ordering/noisy sensor data; keep it as a lead, not confirmation. Validate time ordering, clock skew, same tuple grouping, and provide source quality/confidence.
- In-memory indexes are bounded only for primary deques; secondary index lists and TLS fingerprint maps need retention/capacity policies.

**Reference lessons:** Zeek/Security Onion-style collection and Wazuh's agent-manager model emphasize trusted collection, health, configuration distribution, and lifecycle—not merely ingestion. Add agent enrollment/rotation/revocation and sensor heartbeat/drift status, then correlate endpoint and VNS events only when time windows, identity and source quality are explicit.

## Changes made during this review

- Protected deception risk/decoy interaction endpoints with authentication, required the honeypot-management permission for allow/block controls, deployment, and forced adaptation, and authenticated blocklist reads.
- Removed direct capability-token revocation from request-derived deception behavior; it must occur through an attested/governed path.
- VNS now classifies IPv4/IPv6 correctly, labels malformed-address flows `unknown` instead of lateral, validates flow fields, normalizes DNS names, validates answer IPs, and matches canary/suspicious domains on DNS label boundaries.
- Regression tests added for VNS IPv6, malformed flow input, and DNS canary boundary matching.

## Prioritized next work

1. Add authenticated sensor signatures/replay protection and trustworthy source identity for VNS and deception ingress.
2. Add atomic execution claims/idempotency and CAS state transitions across governance approval and executor.
3. Make STIX/ATT&CK ingestion versioned, provenance-preserving, expiring and health-aware.
4. Bound/expire all process-local caches, token buckets and indexes; add per-tenant quotas.
5. Keep Triune advice semantically distinct from governance permission and add end-to-end tests proving no advised/allowed result alone executes a tool.
6. Add T-Pot/OpenCanary-style sensor isolation, egress limits, deployment manifests and health checks; add Security Onion/Wazuh-style event lineage and operational status views.

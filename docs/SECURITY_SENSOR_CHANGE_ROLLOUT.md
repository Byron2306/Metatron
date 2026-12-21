# Security sensor and rule change rollout

Treat sensor images, configurations, and detection rules as production changes. Compose wiring in this repository provides log mounts and a staged Suricata rules directory, but the sandbox has not exercised the deployment. Operators must use their normal deployment controls and verify every stage below before promoting changes.

## Change record and preflight

- Record the change owner, ticket, target environment, immutable image digest, config/rule revision, intended detection/prevention effect, affected services, rollback revision, and approval.
- Review the upstream release notes and compatibility/security impact. Do not deploy floating `latest` tags to production; pin the reviewed image digest in the environment override/lock file.
- Validate configuration and rules using the exact image version and its native validator. Reject invalid, empty, unexpectedly large, or unreviewed rule sets. Preserve the active and last-known-good revisions.
- Validate Compose rendering, mounts, permissions, health checks, network reachability, resource limits, and sensor-specific privilege requirements in CI/staging. Compare the rendered service diff against the approved change.
- Take a recoverable snapshot of the active configuration/rules and confirm the rollback procedure before proceeding.

## Staged rollout

1. Deploy to an isolated test instance or one non-critical sensor first; keep production enforcement unchanged.
2. Run benign positive and negative fixtures. Verify expected alerts, event timestamps, normalized fields, correlation/deduplication, and that known-good activity is not spuriously blocked.
3. Confirm the health endpoint reports the intended sensor as live, non-demo and fresh, and confirm sensor container health and actual log ingestion independently. A running container alone is not a pass.
4. Promote to a small canary cohort. Monitor event volume, dropped/parse-error counts, CPU/memory, alert quality, and enforcement outcomes through an agreed observation window.
5. Expand in controlled batches only after an operator review and recorded approval. Avoid simultaneous updates across all sensors or rule sources.
6. After promotion, verify the active revision on each target and perform read-back checks for the expected rule/config and representative event.

## Recovery

Immediately stop expansion on health degradation, ingestion gaps, elevated false positives, unexpected blocks, or resource saturation. Restore the exact last-known-good image/config/rule revision atomically; verify restored revision and sensor event flow, then assess and document missed telemetry and any unintended enforcement. Keep the failed candidate and logs for investigation. Do not silently fall back while reporting the candidate as active.

## Current repository boundary

Compose stages Suricata rule candidates and retains a last-known-good active rules target, and the backend exposes sensor freshness/container state. This is not a full orchestrator: no general image rollout coordinator, fleet-wide canary controller, or automatic recovery controller is implemented here. The checklist is therefore an operational control, and its completion must be evidenced by the deployment pipeline and target-environment records. Sensor effectiveness and prevention remain unverified until end-to-end tests are run against the actual integration network.

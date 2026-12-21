# Unified Agent secure enrollment and telemetry contract

## Server configuration

Set both secrets through the deployment secret manager (not in source, images, or checked-in `.env` files):

- `SERAPH_AGENT_SECRET`: at least 32 characters; server-side HMAC secret used by related backend features.
- `SERAPH_ENROLLMENT_KEY`: at least 32 characters; initial/re-enrollment credential delivered to an administrator through a protected channel.

Private-network source addresses no longer grant agent identity. Without the explicit enrollment key or an enrolled agent token, registration and agent endpoints return unauthorized. The server intentionally uses an ephemeral key in development when `SERAPH_AGENT_SECRET` is absent/weak; do not rely on it across restarts. Production-like environments fail startup unless a sufficiently long `SERAPH_AGENT_SECRET` is configured.

## Agent credential lifecycle

Enrollment returns a random per-agent bearer credential once. The backend stores its SHA-256 digest, not the bearer value. A subsequent authenticated registration must present that credential and may rotate it; enrollment-key re-registration also rotates it. A token replacement revokes the preceding token. Existing records that lack `auth_token_sha256` require controlled re-enrollment.

The Python core saves its config with user-only file permissions and atomically replaces it. The desktop wrapper stores its bearer credential in `~/.seraph-agent-auth.json` with mode `0600` where supported. Protect those files with endpoint controls and backups appropriate to the deployment. Do not copy bearer tokens into support logs.

## Heartbeat signature and replay handling

Heartbeats use the enrolled bearer credential to HMAC-sign a canonical JSON envelope containing agent ID, timestamp, unique nonce, and payload. The server rejects missing/invalid signatures, timestamps more than five minutes from server time, replayed nonces, and requests when the nonce database is unavailable. Nonces are recorded in MongoDB with a TTL expiry; MongoDB's unique `_id` constraint provides the atomic duplicate rejection.

This contract is currently implemented for the Python unified-agent core and the desktop wrapper. It does not yet establish parity for every platform UI or for the standalone legacy `unified_agent/server_api.py` service. Keep those clients/services disabled or behind equivalent authentication until individually integrated and tested.

## Command policy

The direct user-facing command route only accepts a small diagnostic/read-only set; other commands, including remediation, are rejected there. This change does not prove that every alternate dispatch path is already connected to governance, so audit each route before enabling remediation. The Python core records a command ID locally before execution and fails closed if that replay ledger cannot be persisted. This is an at-most-once guard, not transactional exactly-once execution: an agent crash after claiming but before completing can leave a command unperformed and requiring operator review.

## Operations and validation notes

1. Provision secrets before deploying server changes; do not put them in installer URLs, shell history, or process arguments where avoidable.
2. Re-enroll existing agents through a trusted administrative process; verify new credentials are persisted and that old tokens stop working.
3. Run the agent contract tests and API tests with the project dependencies installed before enabling heartbeats or commands in production.
4. Validate the canonical backend and legacy server independently. Do not infer that a client is protected because another client uses this contract.
5. MongoDB TTL cleanup is asynchronous; correctness relies on the unique nonce `_id`, not immediate TTL deletion.

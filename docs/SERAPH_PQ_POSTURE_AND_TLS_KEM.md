# SERAPH hybrid post-quantum posture exports and TLS 1.3 X25519MLKEM768

Status: staged for a later Gen 18 cut-in. Nothing in this document changes the
live SERAPH deployment by itself.

## 1. Hybrid PQ signing of ARDA qualification posture exports

Module: `backend/services/pq_posture_signer.py`

* Strict hybrid: every signed export carries **both** an Ed25519 signature and an
  ML-DSA-65 (FIPS 204) signature over the same message:
  `"seraph.arda.posture.v1" || 0x00 || canonical_json(posture)`
  (canonical JSON = UTF-8, sorted keys, no insignificant whitespace, NaN rejected).
* Verification succeeds only if **both** signatures verify against public keys
  pinned out of band by the verifier. Public keys embedded in the envelope are
  informational; their SHA-256 fingerprints are cross-checked but never trusted
  on their own.
* Crypto is performed by the OpenSSL >= 3.5 CLI (`openssl pkeyutl -sign/-verify -rawin`).
  If OpenSSL is missing, older than 3.5, or lacks ML-DSA-65, signing and
  verification fail closed. There is no simulation and no classical-only fallback.
  (The repository's `quantum_security.py` modules are unrelated simulations and
  are not used here.)
* Signatures are detached JSON envelope fields, not CMS/PKCS#7 (OpenSSL 3.5 does
  not support ML-DSA in CMS).

Envelope schema `seraph.arda.posture.hybrid_pq_envelope.v1`:

```json
{
  "envelope_schema": "seraph.arda.posture.hybrid_pq_envelope.v1",
  "domain": "seraph.arda.posture.v1",
  "hybrid_mode": "strict_hybrid_ed25519_ml_dsa_65",
  "required_signatures": ["Ed25519", "ML-DSA-65"],
  "signed_at": "...",
  "openssl_version": "OpenSSL 3.5.x ...",
  "posture": { "...": "unchanged posture document" },
  "posture_sha256": "...",
  "message_sha256": "...",
  "signatures": {
    "Ed25519":   {"algorithm": "Ed25519",   "signature_b64": "...", "public_key_sha256": "..."},
    "ML-DSA-65": {"algorithm": "ML-DSA-65", "signature_b64": "...", "public_key_sha256": "..."}
  },
  "public_keys_pem": {"Ed25519": "...", "ML-DSA-65": "..."}
}
```

### Endpoint behaviour

`GET /api/seraph/qualification/posture` (auth unchanged):

| Request | Keys configured | Response |
|---|---|---|
| no `sign` / `sign=false` | no or yes | Original posture JSON, byte-for-byte same shape as before (100% backwards compatible) |
| `?sign=true` | both keys | 200 hybrid envelope |
| `?sign=true` | missing either key | 409 `pq_posture_signing_not_configured` |
| `?sign=true` | keys set, OpenSSL lacks ML-DSA-65 or key unusable | 503, never an unsigned or classical-only export |

Configuration (paths to PEM private keys; never commit key files):

* `SERAPH_PQ_POSTURE_ED25519_PRIVATE_KEY=/run/secrets/seraph_pq_ed25519.pem`
* `SERAPH_PQ_POSTURE_MLDSA65_PRIVATE_KEY=/run/secrets/seraph_pq_mldsa65.pem`
* `SERAPH_PQ_OPENSSL_BIN` (optional override of the openssl binary)

The live `seraph-backend` image already ships OpenSSL 3.5.10 and the `openssl` CLI,
so no image change is needed for signing; the keys only need to be mounted and the
two env vars set at cut-in.

Generate keys (operator, outside the repo, restrictive permissions):

```bash
openssl genpkey -algorithm ED25519 -out seraph_pq_ed25519.pem
openssl genpkey -algorithm ML-DSA-65 -out seraph_pq_mldsa65.pem
chmod 600 seraph_pq_ed25519.pem seraph_pq_mldsa65.pem
openssl pkey -in seraph_pq_ed25519.pem -pubout -out seraph_pq_ed25519.pub.pem
openssl pkey -in seraph_pq_mldsa65.pem -pubout -out seraph_pq_mldsa65.pub.pem
```

Offline helper:

```bash
python -m backend.services.pq_posture_signer capabilities
python -m backend.services.pq_posture_signer sign --in posture.json --out envelope.json
python -m backend.services.pq_posture_signer verify --envelope envelope.json \
  --ed25519-pub seraph_pq_ed25519.pub.pem --mldsa65-pub seraph_pq_mldsa65.pub.pem
```

## 2. TLS 1.3 hybrid PQ key exchange (X25519MLKEM768) for seraph-frontend nginx

Live observation (Lenovo, 24 Dec 2026): `seraph-frontend` runs nginx/1.31.11
(Alpine 3.24.4), built with OpenSSL 3.5.9 and running with OpenSSL 3.5.10. The
container has no `openssl` CLI, but a host `openssl s_client -tls1_3 -groups
X25519MLKEM768` handshake to `127.0.0.1:3443` already negotiates
`X25519MLKEM768`, and a default TLS 1.3 client also negotiates `X25519MLKEM768`.
So **no base-image change is required**; the directive below makes the hybrid
group explicit and preferred, and keeps classical groups for older clients.

Verified directive for nginx built against OpenSSL >= 3.5 (inside each TLS
`server` block, or in `http`):

```nginx
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

Template: `deploy/seraph-pq-tls/nginx-tls-x25519mlkem768.conf.template` (the live
`/data/byron/seraph-tls/nginx-tls.conf` plus that one directive in the 443 server).

If a future frontend image ships OpenSSL < 3.5 (for example older `nginx:alpine`
bases built on OpenSSL 3.3), nginx refuses to start with
`SSL_CTX_set1_curves_list("X25519MLKEM768:...") failed`. In that case either:

1. rebuild the frontend from an `nginx:alpine` / `nginx:stable-alpine` base that
   ships OpenSSL >= 3.5 (nginx 1.29+ Alpine images do), or
2. terminate TLS on a host or sidecar proxy built with OpenSSL >= 3.5 and proxy to
   the frontend over the Docker network.

The staged apply script checks capability first and refuses to modify the config
if `X25519MLKEM768` cannot be negotiated, so nginx is never broken by this change.

Honest limits: this protects the TLS key exchange against harvest-now,
decrypt-later. The TLS certificate itself remains classical (the current
certificate is self-signed), and Tailscale/WireGuard transport is not PQ.

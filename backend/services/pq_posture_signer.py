"""Hybrid post-quantum signer/verifier for SERAPH ARDA qualification posture exports.

Strict hybrid mode: every export carries BOTH an Ed25519 signature and an
ML-DSA-65 (FIPS 204) signature over the same domain-separated canonical JSON
message, and verification succeeds only when BOTH signatures verify against
caller-pinned public keys.

All cryptographic operations are delegated to the OpenSSL >= 3.5 command-line
tool (openssl pkeyutl), which implements Ed25519 and ML-DSA natively. Nothing
here emulates, simulates, or falls back to a classical-only signature: if
OpenSSL is missing, older than 3.5, or does not provide ML-DSA-65, signing and
verification fail closed with PQUnavailableError.

Key material is never generated, stored, or logged by this module. Private keys
are read by OpenSSL directly from operator-configured paths.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

DOMAIN = "seraph.arda.posture.v1"
ENVELOPE_SCHEMA = "seraph.arda.posture.hybrid_pq_envelope.v1"
HYBRID_MODE = "strict_hybrid_ed25519_ml_dsa_65"
CLASSICAL_ALG = "Ed25519"
PQ_ALG = "ML-DSA-65"
REQUIRED_SIGNATURES: Tuple[str, ...] = (CLASSICAL_ALG, PQ_ALG)

ED25519_SIGNATURE_LEN = 64
ML_DSA_65_SIGNATURE_LEN = 3309

ENV_ED25519_PRIVATE_KEY = "SERAPH_PQ_POSTURE_ED25519_PRIVATE_KEY"
ENV_MLDSA65_PRIVATE_KEY = "SERAPH_PQ_POSTURE_MLDSA65_PRIVATE_KEY"
ENV_OPENSSL_BIN = "SERAPH_PQ_OPENSSL_BIN"

_OPENSSL_TIMEOUT_SECONDS = 20
_VERSION_RE = re.compile(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)")


class PQPostureError(Exception):
    """Base error for posture signing/verification."""


class PQUnavailableError(PQPostureError):
    """OpenSSL cannot provide real Ed25519 + ML-DSA-65 operations."""


class PQConfigurationError(PQPostureError):
    """Signing keys are not configured or unusable."""


class PQEnvelopeError(PQPostureError):
    """Envelope is malformed."""


# ---------------------------------------------------------------------------
# Canonicalisation and domain separation
# ---------------------------------------------------------------------------

def _check_json_safe(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise PQEnvelopeError("non_finite_float_at:" + path)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise PQEnvelopeError("non_string_key_at:" + path)
            _check_json_safe(item, path + "." + key)
        return
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _check_json_safe(item, path + "[" + str(idx) + "]")
        return
    raise PQEnvelopeError("non_json_type_at:" + path + ":" + type(value).__name__)


def canonical_json_bytes(payload: Any) -> bytes:
    """Deterministic UTF-8 JSON: sorted keys, no insignificant whitespace."""
    _check_json_safe(payload)
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def signing_message(posture: Mapping[str, Any], domain: str = DOMAIN) -> bytes:
    """domain || 0x00 || canonical_json(posture)."""
    if not isinstance(posture, Mapping):
        raise PQEnvelopeError("posture_must_be_object")
    return domain.encode("utf-8") + b"\x00" + canonical_json_bytes(dict(posture))


# ---------------------------------------------------------------------------
# OpenSSL capability detection and primitives
# ---------------------------------------------------------------------------

def _openssl_bin() -> str:
    configured = os.environ.get(ENV_OPENSSL_BIN, "").strip()
    if configured:
        return configured
    found = shutil.which("openssl")
    if not found:
        raise PQUnavailableError("openssl_binary_not_found")
    return found


def _run_openssl(args, cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            [_openssl_bin(), *args],
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=_OPENSSL_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError as exc:
        raise PQUnavailableError("openssl_binary_not_found") from exc
    except subprocess.TimeoutExpired as exc:
        raise PQUnavailableError("openssl_timeout") from exc


def openssl_capabilities() -> Dict[str, Any]:
    """Report whether the local OpenSSL provides real Ed25519 and ML-DSA-65."""
    info: Dict[str, Any] = {
        "openssl_version": None,
        "openssl_version_ok": False,
        "ed25519": False,
        "ml_dsa_65": False,
        "hybrid_pq_available": False,
    }
    try:
        ver = _run_openssl(["version"])
    except PQUnavailableError as exc:
        info["error"] = str(exc)
        return info
    text = ver.stdout.decode("utf-8", "replace").strip()
    info["openssl_version"] = text or None
    match = _VERSION_RE.search(text)
    if match:
        major, minor = int(match.group(1)), int(match.group(2))
        info["openssl_version_ok"] = (major, minor) >= (3, 5)
    sigs = _run_openssl(["list", "-signature-algorithms"])
    listing = sigs.stdout.decode("utf-8", "replace")
    tokens = {t.strip().upper() for t in re.split(r"[,\s{}]+", listing) if t.strip()}
    info["ed25519"] = "ED25519" in tokens
    info["ml_dsa_65"] = bool({"ML-DSA-65", "MLDSA65", "ID-ML-DSA-65"} & tokens)
    info["hybrid_pq_available"] = bool(
        info["openssl_version_ok"] and info["ed25519"] and info["ml_dsa_65"]
    )
    return info


def require_hybrid_pq_available() -> Dict[str, Any]:
    caps = openssl_capabilities()
    if not caps.get("hybrid_pq_available"):
        raise PQUnavailableError(
            "hybrid_pq_unavailable: requires OpenSSL >= 3.5 with Ed25519 and ML-DSA-65"
        )
    return caps


def _write_private(directory: Path, name: str, data: bytes) -> Path:
    path = directory / name
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return path


def _public_key_der(public_key_pem: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="seraph-pq-") as tmp:
        d = Path(tmp)
        _write_private(d, "pub.pem", public_key_pem)
        proc = _run_openssl(["pkey", "-pubin", "-in", "pub.pem", "-outform", "DER"], cwd=str(d))
        if proc.returncode != 0 or not proc.stdout:
            raise PQEnvelopeError("invalid_public_key")
        return proc.stdout


def public_key_fingerprint(public_key_pem: bytes) -> str:
    return hashlib.sha256(_public_key_der(public_key_pem)).hexdigest()


def _public_key_from_private(private_key_path: str) -> bytes:
    path = Path(private_key_path)
    if not path.is_file():
        raise PQConfigurationError("private_key_path_not_found")
    proc = _run_openssl(["pkey", "-in", str(path), "-pubout"])
    if proc.returncode != 0 or b"PUBLIC KEY" not in proc.stdout:
        raise PQConfigurationError("private_key_unreadable_or_invalid")
    return proc.stdout


def _sign(private_key_path: str, message: bytes, expected_len: int) -> bytes:
    path = Path(private_key_path)
    if not path.is_file():
        raise PQConfigurationError("private_key_path_not_found")
    with tempfile.TemporaryDirectory(prefix="seraph-pq-") as tmp:
        d = Path(tmp)
        _write_private(d, "msg.bin", message)
        proc = _run_openssl(
            ["pkeyutl", "-sign", "-inkey", str(path), "-rawin", "-in", "msg.bin", "-out", "sig.bin"],
            cwd=str(d),
        )
        sig_path = d / "sig.bin"
        if proc.returncode != 0 or not sig_path.exists():
            raise PQConfigurationError("openssl_sign_failed")
        signature = sig_path.read_bytes()
    if len(signature) != expected_len:
        raise PQConfigurationError(
            "unexpected_signature_length:" + str(len(signature)) + "!=expected:" + str(expected_len)
        )
    return signature


def _verify(public_key_pem: bytes, message: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory(prefix="seraph-pq-") as tmp:
        d = Path(tmp)
        _write_private(d, "pub.pem", public_key_pem)
        _write_private(d, "msg.bin", message)
        _write_private(d, "sig.bin", signature)
        proc = _run_openssl(
            [
                "pkeyutl", "-verify", "-pubin", "-inkey", "pub.pem",
                "-rawin", "-in", "msg.bin", "-sigfile", "sig.bin",
            ],
            cwd=str(d),
        )
        return proc.returncode == 0 and b"Signature Verified Successfully" in proc.stdout


# ---------------------------------------------------------------------------
# Key configuration (environment / paths only; never committed)
# ---------------------------------------------------------------------------

def signing_keys_configured(environ: Optional[Mapping[str, str]] = None) -> bool:
    env = os.environ if environ is None else environ
    return bool(env.get(ENV_ED25519_PRIVATE_KEY, "").strip()) and bool(
        env.get(ENV_MLDSA65_PRIVATE_KEY, "").strip()
    )


def configured_signing_key_paths(
    environ: Optional[Mapping[str, str]] = None,
) -> Tuple[str, str]:
    env = os.environ if environ is None else environ
    ed = env.get(ENV_ED25519_PRIVATE_KEY, "").strip()
    ml = env.get(ENV_MLDSA65_PRIVATE_KEY, "").strip()
    if not ed or not ml:
        raise PQConfigurationError(
            "signing_keys_not_configured: set "
            + ENV_ED25519_PRIVATE_KEY + " and " + ENV_MLDSA65_PRIVATE_KEY
        )
    return ed, ml


# ---------------------------------------------------------------------------
# Sign / verify
# ---------------------------------------------------------------------------

def sign_posture(
    posture: Mapping[str, Any],
    *,
    ed25519_private_key_path: str,
    mldsa65_private_key_path: str,
) -> Dict[str, Any]:
    """Return a strict hybrid envelope over posture. Fails closed if PQ is unavailable."""
    caps = require_hybrid_pq_available()
    message = signing_message(posture)
    ed_sig = _sign(ed25519_private_key_path, message, ED25519_SIGNATURE_LEN)
    ml_sig = _sign(mldsa65_private_key_path, message, ML_DSA_65_SIGNATURE_LEN)
    ed_pub = _public_key_from_private(ed25519_private_key_path)
    ml_pub = _public_key_from_private(mldsa65_private_key_path)
    posture_obj = json.loads(canonical_json_bytes(dict(posture)).decode("utf-8"))
    return {
        "envelope_schema": ENVELOPE_SCHEMA,
        "domain": DOMAIN,
        "hybrid_mode": HYBRID_MODE,
        "required_signatures": list(REQUIRED_SIGNATURES),
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "openssl_version": caps.get("openssl_version"),
        "posture": posture_obj,
        "posture_sha256": hashlib.sha256(canonical_json_bytes(posture_obj)).hexdigest(),
        "message_sha256": hashlib.sha256(message).hexdigest(),
        "signatures": {
            CLASSICAL_ALG: {
                "algorithm": CLASSICAL_ALG,
                "signature_b64": base64.b64encode(ed_sig).decode("ascii"),
                "public_key_sha256": hashlib.sha256(_public_key_der(ed_pub)).hexdigest(),
            },
            PQ_ALG: {
                "algorithm": PQ_ALG,
                "signature_b64": base64.b64encode(ml_sig).decode("ascii"),
                "public_key_sha256": hashlib.sha256(_public_key_der(ml_pub)).hexdigest(),
            },
        },
        "public_keys_pem": {
            CLASSICAL_ALG: ed_pub.decode("ascii"),
            PQ_ALG: ml_pub.decode("ascii"),
        },
        "verification_note": (
            "Strict hybrid: both Ed25519 and ML-DSA-65 must verify against "
            "out-of-band pinned public keys. Embedded public keys are informational only."
        ),
    }


def sign_posture_from_env(
    posture: Mapping[str, Any],
    environ: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    ed, ml = configured_signing_key_paths(environ)
    return sign_posture(posture, ed25519_private_key_path=ed, mldsa65_private_key_path=ml)


def _decode_sig(entry: Any, algorithm: str, expected_len: int) -> Tuple[Optional[bytes], Optional[str]]:
    if not isinstance(entry, Mapping):
        return None, "missing_signature:" + algorithm
    if entry.get("algorithm") != algorithm:
        return None, "algorithm_mismatch:" + algorithm
    raw = entry.get("signature_b64")
    if not isinstance(raw, str) or not raw:
        return None, "missing_signature:" + algorithm
    try:
        sig = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError):
        return None, "invalid_signature_encoding:" + algorithm
    if len(sig) != expected_len:
        return None, "invalid_signature_length:" + algorithm
    return sig, None


def verify_envelope(
    envelope: Mapping[str, Any],
    *,
    ed25519_public_key_pem: bytes,
    mldsa65_public_key_pem: bytes,
) -> Dict[str, Any]:
    """Verify a strict hybrid envelope against pinned public keys.

    Returns a result dict; valid is True only if both signatures verify.
    """
    result: Dict[str, Any] = {
        "valid": False,
        "hybrid_mode": HYBRID_MODE,
        "ed25519_verified": False,
        "ml_dsa_65_verified": False,
        "errors": [],
    }
    errors = result["errors"]
    try:
        require_hybrid_pq_available()
    except PQUnavailableError as exc:
        errors.append(str(exc))
        return result

    if not isinstance(envelope, Mapping):
        errors.append("envelope_must_be_object")
        return result
    if envelope.get("envelope_schema") != ENVELOPE_SCHEMA:
        errors.append("envelope_schema_mismatch")
    if envelope.get("domain") != DOMAIN:
        errors.append("domain_mismatch")
    if envelope.get("hybrid_mode") != HYBRID_MODE:
        errors.append("hybrid_mode_mismatch")
    if list(envelope.get("required_signatures") or []) != list(REQUIRED_SIGNATURES):
        errors.append("required_signatures_mismatch")
    posture = envelope.get("posture")
    if not isinstance(posture, Mapping):
        errors.append("missing_posture")
        return result

    try:
        message = signing_message(posture)
        posture_digest = hashlib.sha256(canonical_json_bytes(dict(posture))).hexdigest()
    except PQEnvelopeError as exc:
        errors.append(str(exc))
        return result
    if envelope.get("posture_sha256") != posture_digest:
        errors.append("posture_sha256_mismatch")
    if envelope.get("message_sha256") != hashlib.sha256(message).hexdigest():
        errors.append("message_sha256_mismatch")

    signatures = envelope.get("signatures")
    if not isinstance(signatures, Mapping):
        errors.append("missing_signatures")
        signatures = {}
    extra = sorted(set(signatures) - set(REQUIRED_SIGNATURES))
    if extra:
        errors.append("unexpected_signature_entries:" + ",".join(extra))

    ed_sig, err = _decode_sig(signatures.get(CLASSICAL_ALG), CLASSICAL_ALG, ED25519_SIGNATURE_LEN)
    if err:
        errors.append(err)
    ml_sig, err = _decode_sig(signatures.get(PQ_ALG), PQ_ALG, ML_DSA_65_SIGNATURE_LEN)
    if err:
        errors.append(err)

    try:
        ed_fp = public_key_fingerprint(ed25519_public_key_pem)
        ml_fp = public_key_fingerprint(mldsa65_public_key_pem)
    except PQEnvelopeError:
        errors.append("invalid_pinned_public_key")
        return result

    ed_entry = signatures.get(CLASSICAL_ALG)
    if isinstance(ed_entry, Mapping) and ed_entry.get("public_key_sha256") not in (None, ed_fp):
        errors.append("ed25519_public_key_fingerprint_mismatch")
    ml_entry = signatures.get(PQ_ALG)
    if isinstance(ml_entry, Mapping) and ml_entry.get("public_key_sha256") not in (None, ml_fp):
        errors.append("ml_dsa_65_public_key_fingerprint_mismatch")

    if ed_sig is not None:
        result["ed25519_verified"] = _verify(ed25519_public_key_pem, message, ed_sig)
        if not result["ed25519_verified"]:
            errors.append("ed25519_signature_invalid")
    if ml_sig is not None:
        result["ml_dsa_65_verified"] = _verify(mldsa65_public_key_pem, message, ml_sig)
        if not result["ml_dsa_65_verified"]:
            errors.append("ml_dsa_65_signature_invalid")

    result["valid"] = bool(
        not errors and result["ed25519_verified"] and result["ml_dsa_65_verified"]
    )
    return result


def _main(argv=None) -> int:
    """Offline helper: sign/verify posture JSON files.

    sign   --in posture.json --out envelope.json   (keys from env paths)
    verify --envelope envelope.json --ed25519-pub ed.pub.pem --mldsa65-pub ml.pub.pem
    capabilities
    """
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="SERAPH hybrid PQ posture export helper")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--in", dest="inp", required=True)
    s.add_argument("--out", dest="out", required=True)
    v = sub.add_parser("verify")
    v.add_argument("--envelope", required=True)
    v.add_argument("--ed25519-pub", required=True)
    v.add_argument("--mldsa65-pub", required=True)
    sub.add_parser("capabilities")
    args = parser.parse_args(argv)

    if args.cmd == "capabilities":
        print(json.dumps(openssl_capabilities(), indent=2, sort_keys=True))
        return 0
    if args.cmd == "sign":
        posture = json.loads(Path(args.inp).read_text(encoding="utf-8"))
        try:
            env = sign_posture_from_env(posture)
        except PQPostureError as exc:
            print(json.dumps({"signed": False, "error": str(exc)}), file=sys.stderr)
            return 2
        Path(args.out).write_text(json.dumps(env, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({"signed": True, "out": args.out, "posture_sha256": env["posture_sha256"]}))
        return 0
    envelope = json.loads(Path(args.envelope).read_text(encoding="utf-8"))
    res = verify_envelope(
        envelope,
        ed25519_public_key_pem=Path(args.ed25519_pub).read_bytes(),
        mldsa65_public_key_pem=Path(args.mldsa65_pub).read_bytes(),
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(_main())

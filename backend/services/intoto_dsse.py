"""in-toto Attestation Framework v1 Statements wrapped in DSSE (Dead Simple Signing Envelope) with Ed25519.

Implements Phase 1 - #10 in-toto Evidence Provenance:
- Canonical DSSE v1 Pre-Authentication Encoding (PAE).
- in-toto Statement v1 (_type: https://in-toto.io/Statement/v1) with subject SHA-256 digests and typed predicates.
- Asymmetric Ed25519 local signing & verification (zero internet/Fulcio dependency for air-gapped Lenovo verification).
- Optional multi-signature witness support (e.g. arda-slh-dsa-192s-witness) and opt-in Acer/Rekor transparency anchoring.
- Cryptographic parent_links SHA-256 chaining across collection -> policy_decision -> soar_receipt -> tvr.
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

logger = logging.getLogger(__name__)

INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
DSSE_INTOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
SERAPH_TVR_PREDICATE_TYPE = "https://seraph.local/attestation/tvr/v1"
SERAPH_LINK_PREDICATE_TYPE = "https://seraph.local/attestation/link/v1"
DEFAULT_ED25519_KEYID = "seraph-ed25519-lenovo-2026"


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Exact DSSE v1 Pre-Authentication Encoding:
    DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>
    """
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def generate_ed25519_keypair() -> Tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def private_key_to_pem(priv: Ed25519PrivateKey) -> str:
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def public_key_to_pem(pub: Ed25519PublicKey) -> str:
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def load_private_key_pem(pem_text: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem_text.encode("utf-8"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key")
    return key


def load_public_key_pem(pem_text: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem_text.encode("utf-8"))
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError("Expected Ed25519 public key")
    return key


def load_or_create_local_ed25519_keypair(
    key_dir: Optional[Path] = None,
) -> Tuple[Ed25519PrivateKey, Ed25519PublicKey, str]:
    """Load Ed25519 keypair from env PEM or local key_dir (creating it on first use)."""
    keyid = os.environ.get("SERAPH_INTOTO_KEYID", DEFAULT_ED25519_KEYID).strip() or DEFAULT_ED25519_KEYID
    env_pem = os.environ.get("SERAPH_INTOTO_ED25519_PRIVATE_KEY_PEM", "").strip()
    if env_pem:
        priv = load_private_key_pem(env_pem)
        return priv, priv.public_key(), keyid

    resolved_dir = Path(key_dir) if key_dir is not None else Path(
        os.environ.get("SERAPH_INTOTO_KEY_DIR", str(Path.home() / ".seraph" / "keys"))
    )
    priv_path = resolved_dir / "seraph_intoto_ed25519.pem"
    pub_path = resolved_dir / "seraph_intoto_ed25519.pub.pem"
    if priv_path.is_file():
        priv = load_private_key_pem(priv_path.read_text(encoding="utf-8"))
        return priv, priv.public_key(), keyid

    resolved_dir.mkdir(parents=True, exist_ok=True)
    priv, pub = generate_ed25519_keypair()
    priv_path.write_text(private_key_to_pem(priv), encoding="utf-8")
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    pub_path.write_text(public_key_to_pem(pub), encoding="utf-8")
    return priv, pub, keyid


def build_intoto_statement(
    subjects: List[Dict[str, Any]],
    predicate_type: str,
    predicate: Dict[str, Any],
) -> Dict[str, Any]:
    if not subjects:
        raise ValueError("in-toto Statement requires at least one subject")
    normalized_subjects: List[Dict[str, Any]] = []
    for subj in subjects:
        name = str(subj.get("name") or "").strip()
        digest = subj.get("digest")
        if not name or not isinstance(digest, dict) or not digest.get("sha256"):
            raise ValueError("Each in-toto subject requires name and digest.sha256")
        normalized_subjects.append({"name": name, "digest": {"sha256": str(digest["sha256"])}})
    return {
        "_type": INTOTO_STATEMENT_TYPE,
        "subject": normalized_subjects,
        "predicateType": predicate_type,
        "predicate": predicate,
    }


def sign_dsse_statement(
    statement: Dict[str, Any],
    *,
    private_key: Ed25519PrivateKey,
    keyid: str = DEFAULT_ED25519_KEYID,
    payload_type: str = DSSE_INTOTO_PAYLOAD_TYPE,
    witness_signers: Optional[List[Tuple[str, Callable[[bytes], bytes]]]] = None,
) -> Dict[str, Any]:
    """Sign an in-toto Statement into a canonical DSSE envelope using PAE."""
    payload_bytes = canonical_json_bytes(statement)
    pae = dsse_pae(payload_type, payload_bytes)
    primary_sig = private_key.sign(pae)
    signatures: List[Dict[str, str]] = [
        {
            "keyid": keyid,
            "sig": base64.b64encode(primary_sig).decode("ascii"),
        }
    ]
    for witness_keyid, signer_fn in (witness_signers or []):
        w_sig = signer_fn(pae)
        signatures.append({
            "keyid": witness_keyid,
            "sig": base64.b64encode(w_sig).decode("ascii"),
        })
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": signatures,
    }


def verify_dsse_envelope(
    envelope: Dict[str, Any],
    *,
    public_keys: Dict[str, Ed25519PublicKey],
    expected_payload_type: str = DSSE_INTOTO_PAYLOAD_TYPE,
    expected_subjects: Optional[Dict[str, str]] = None,
    witness_verifiers: Optional[Dict[str, Callable[[bytes, bytes], bool]]] = None,
    require_all_signatures: bool = False,
) -> Dict[str, Any]:
    """Verify DSSE envelope PAE signature(s), decode in-toto Statement, and check subject digests."""
    try:
        payload_type = str(envelope.get("payloadType") or "")
        if payload_type != expected_payload_type:
            return {"valid": False, "reason": f"unexpected_payload_type:{payload_type}"}
        payload_b64 = envelope.get("payload")
        if not isinstance(payload_b64, str) or not payload_b64:
            return {"valid": False, "reason": "missing_payload"}
        payload_bytes = base64.b64decode(payload_b64.encode("ascii"), validate=True)
        signatures = envelope.get("signatures")
        if not isinstance(signatures, list) or not signatures:
            return {"valid": False, "reason": "missing_signatures"}

        pae = dsse_pae(payload_type, payload_bytes)
        verified_keyids: List[str] = []
        failed_keyids: List[str] = []
        for sig_entry in signatures:
            if not isinstance(sig_entry, dict):
                failed_keyids.append("malformed")
                continue
            kid = str(sig_entry.get("keyid") or "")
            sig_b64 = sig_entry.get("sig")
            if not kid or not isinstance(sig_b64, str):
                failed_keyids.append(kid or "unknown")
                continue
            try:
                sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
            except Exception:
                failed_keyids.append(kid)
                continue

            if kid in public_keys:
                try:
                    public_keys[kid].verify(sig_bytes, pae)
                    verified_keyids.append(kid)
                except InvalidSignature:
                    failed_keyids.append(kid)
            elif witness_verifiers and kid in witness_verifiers:
                if witness_verifiers[kid](pae, sig_bytes):
                    verified_keyids.append(kid)
                else:
                    failed_keyids.append(kid)
            elif require_all_signatures:
                failed_keyids.append(kid)

        if not verified_keyids or (require_all_signatures and failed_keyids) or any(k in public_keys for k in failed_keyids):
            return {
                "valid": False,
                "reason": "dsse_signature_verification_failed",
                "verified_keyids": verified_keyids,
                "failed_keyids": failed_keyids,
            }

        statement = json.loads(payload_bytes.decode("utf-8"))
        if statement.get("_type") != INTOTO_STATEMENT_TYPE:
            return {"valid": False, "reason": "invalid_intoto_statement_type"}

        if expected_subjects:
            stmt_subjects = {
                str(s.get("name")): str((s.get("digest") or {}).get("sha256") or "")
                for s in (statement.get("subject") or [])
                if isinstance(s, dict)
            }
            for name, expected_sha in expected_subjects.items():
                if stmt_subjects.get(name) != expected_sha:
                    return {"valid": False, "reason": f"subject_digest_mismatch:{name}"}

        return {
            "valid": True,
            "reason": "verified",
            "verified_keyids": verified_keyids,
            "statement": statement,
            "statement_sha256": sha256_hex(payload_bytes),
        }
    except Exception as exc:
        return {"valid": False, "reason": f"dsse_verification_error:{type(exc).__name__}"}


def build_stage_link(
    stage: str,
    artifact_digest: str,
    *,
    parent_links: Optional[List[str]] = None,
    trace_id: str = "",
    metadata: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a deterministic in-toto stage link record whose own link_sha256 chains to parent_links."""
    body = {
        "stage": stage,
        "artifact_digest": artifact_digest,
        "parent_links": list(parent_links or []),
        "trace_id": trace_id,
        "metadata": dict(metadata or {}),
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    link_hash = "sha256:" + sha256_hex(canonical_json_bytes(body))
    return {**body, "link_sha256": link_hash}


def verify_link_chain(links: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Verify that every stage link hash matches its canonical body and every parent_link resolves."""
    link_list = list(links)
    if not link_list:
        return {"valid": True, "checked": 0, "reason": "no_links"}
    seen_hashes: set[str] = set()
    for idx, link in enumerate(link_list):
        claimed = str(link.get("link_sha256") or "")
        body = {k: v for k, v in link.items() if k != "link_sha256"}
        expected = "sha256:" + sha256_hex(canonical_json_bytes(body))
        if claimed != expected:
            return {"valid": False, "checked": idx, "reason": f"link_digest_tampered:{link.get('stage', idx)}"}
        for parent in (link.get("parent_links") or []):
            if parent not in seen_hashes:
                return {"valid": False, "checked": idx, "reason": f"missing_parent_link:{parent}"}
        seen_hashes.add(claimed)
    return {"valid": True, "checked": len(link_list), "reason": "verified", "leaf_hash": link_list[-1]["link_sha256"]}


def anchor_digest_to_transparency_log(
    statement_sha256: str,
    *,
    verifier_url: Optional[str] = None,
    timeout_seconds: float = 2.0,
) -> Dict[str, Any]:
    """Opt-in anchoring of a TVR statement SHA-256 to ARDA phase4 verifier / Rekor.
    Never makes outbound calls when SERAPH_TRANSPARENCY_ANCHOR_URL is unset.
    """
    url = (verifier_url or os.environ.get("SERAPH_TRANSPARENCY_ANCHOR_URL", "")).strip()
    if not url:
        return {"anchored": False, "mode": "offline_local", "statement_sha256": statement_sha256}
    try:
        payload = canonical_json_bytes({
            "statement_sha256": statement_sha256,
            "anchored_at": datetime.now(timezone.utc).isoformat(),
        })
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return {"anchored": True, "status": resp.status, "response": body[:512], "statement_sha256": statement_sha256}
    except Exception as exc:
        return {"anchored": False, "error": f"{type(exc).__name__}: {exc}", "statement_sha256": statement_sha256}

"""Tests for hybrid PQ (Ed25519 + ML-DSA-65) SERAPH qualification posture exports."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.services import pq_posture_signer as pq  # noqa: E402

pytestmark = pytest.mark.unit

CAPS = pq.openssl_capabilities()
needs_pq = pytest.mark.skipif(
    not CAPS.get("hybrid_pq_available"),
    reason="OpenSSL >= 3.5 with ML-DSA-65 required",
)


def _gen(alg: str, path: Path) -> Path:
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", alg, "-out", str(path)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    os.chmod(path, 0o600)
    return path


def _pub(priv: Path) -> bytes:
    return subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    if not CAPS.get("hybrid_pq_available"):
        pytest.skip("OpenSSL >= 3.5 with ML-DSA-65 required")
    d = tmp_path_factory.mktemp("pqkeys")
    ed = _gen("ED25519", d / "ed.pem")
    ml = _gen("ML-DSA-65", d / "ml.pem")
    ed2 = _gen("ED25519", d / "ed2.pem")
    ml2 = _gen("ML-DSA-65", d / "ml2.pem")
    return {
        "ed": ed, "ml": ml, "ed2": ed2, "ml2": ml2,
        "ed_pub": _pub(ed), "ml_pub": _pub(ml),
        "ed2_pub": _pub(ed2), "ml2_pub": _pub(ml2),
    }


@pytest.fixture
def posture():
    return {
        "generated_at": "2026-12-24T04:00:00+00:00",
        "kernel_bpf_touched": False,
        "pinned_catalogs": {"mitre_attack": {"verified": True, "digest_short": "abc123"}},
        "phase_modules": [{"phase": "phase1", "name": "in-toto DSSE Attestation", "ready": True}],
        "q118_verifier_boundary": {"repo_clean": True, "violations": []},
        "note": "unicode \u2713 and nested",
    }


def _verify(env, keys, ed=None, ml=None):
    return pq.verify_envelope(
        env,
        ed25519_public_key_pem=ed or keys["ed_pub"],
        mldsa65_public_key_pem=ml or keys["ml_pub"],
    )


def _sign(posture, keys):
    return pq.sign_posture(
        posture, ed25519_private_key_path=str(keys["ed"]), mldsa65_private_key_path=str(keys["ml"])
    )


# --- canonicalisation -------------------------------------------------------

def test_canonical_json_is_order_independent():
    a = {"b": 1, "a": [1, 2, {"z": None, "y": True}]}
    b = {"a": [1, 2, {"y": True, "z": None}], "b": 1}
    assert pq.canonical_json_bytes(a) == pq.canonical_json_bytes(b)
    assert pq.canonical_json_bytes(a) == b'{"a":[1,2,{"y":true,"z":null}],"b":1}'


def test_signing_message_is_domain_separated(posture):
    msg = pq.signing_message(posture)
    assert msg.startswith(b"seraph.arda.posture.v1\x00")
    assert pq.DOMAIN == "seraph.arda.posture.v1"
    assert msg != pq.signing_message(posture, domain="other.domain")


def test_canonical_json_rejects_non_json_and_nan():
    with pytest.raises(pq.PQEnvelopeError):
        pq.canonical_json_bytes({"x": float("nan")})
    with pytest.raises(pq.PQEnvelopeError):
        pq.canonical_json_bytes({"x": object()})


# --- valid hybrid -----------------------------------------------------------

@needs_pq
def test_valid_hybrid_sign_and_verify(posture, keys):
    env = _sign(posture, keys)
    assert env["envelope_schema"] == pq.ENVELOPE_SCHEMA
    assert env["domain"] == "seraph.arda.posture.v1"
    assert env["hybrid_mode"] == "strict_hybrid_ed25519_ml_dsa_65"
    assert env["required_signatures"] == ["Ed25519", "ML-DSA-65"]
    assert env["posture"] == posture
    assert len(base64.b64decode(env["signatures"]["Ed25519"]["signature_b64"])) == 64
    assert len(base64.b64decode(env["signatures"]["ML-DSA-65"]["signature_b64"])) == 3309
    res = _verify(env, keys)
    assert res["valid"] is True, res
    assert res["ed25519_verified"] and res["ml_dsa_65_verified"]
    assert res["errors"] == []


@needs_pq
def test_signature_covers_reordered_keys_equally(posture, keys):
    env = _sign(posture, keys)
    env["posture"] = dict(reversed(list(env["posture"].items())))
    assert _verify(env, keys)["valid"] is True


@needs_pq
def test_signatures_are_real_openssl_mldsa_and_ed25519(posture, keys, tmp_path):
    """Independently verify each signature with the openssl CLI."""
    env = _sign(posture, keys)
    msg = tmp_path / "msg.bin"
    msg.write_bytes(pq.signing_message(env["posture"]))
    for alg, pub, key in (("Ed25519", keys["ed_pub"], "ed"), ("ML-DSA-65", keys["ml_pub"], "ml")):
        (tmp_path / f"{key}.pub").write_bytes(pub)
        (tmp_path / f"{key}.sig").write_bytes(base64.b64decode(env["signatures"][alg]["signature_b64"]))
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(tmp_path / f"{key}.pub"),
             "-rawin", "-in", str(msg), "-sigfile", str(tmp_path / f"{key}.sig")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        assert proc.returncode == 0, alg


# --- tampering --------------------------------------------------------------

@needs_pq
@pytest.mark.parametrize("mutate", [
    lambda p: p.__setitem__("kernel_bpf_touched", True),
    lambda p: p["pinned_catalogs"]["mitre_attack"].__setitem__("verified", False),
    lambda p: p["phase_modules"].append({"phase": "x"}),
    lambda p: p.pop("q118_verifier_boundary"),
])
def test_tampered_posture_fails(posture, keys, mutate):
    env = _sign(posture, keys)
    mutate(env["posture"])
    res = _verify(env, keys)
    assert res["valid"] is False
    assert "posture_sha256_mismatch" in res["errors"]


@needs_pq
def test_tampered_posture_with_recomputed_digests_still_fails_signatures(posture, keys):
    import hashlib
    env = _sign(posture, keys)
    env["posture"]["kernel_bpf_touched"] = True
    env["posture_sha256"] = hashlib.sha256(pq.canonical_json_bytes(env["posture"])).hexdigest()
    env["message_sha256"] = hashlib.sha256(pq.signing_message(env["posture"])).hexdigest()
    res = _verify(env, keys)
    assert res["valid"] is False
    assert res["ed25519_verified"] is False
    assert res["ml_dsa_65_verified"] is False


@needs_pq
def test_domain_tamper_fails(posture, keys):
    env = _sign(posture, keys)
    env["domain"] = "seraph.arda.posture.v0"
    assert _verify(env, keys)["valid"] is False


# --- Ed25519 missing / bad --------------------------------------------------

@needs_pq
def test_missing_ed25519_signature_fails(posture, keys):
    env = _sign(posture, keys)
    del env["signatures"]["Ed25519"]
    res = _verify(env, keys)
    assert res["valid"] is False
    assert "missing_signature:Ed25519" in res["errors"]
    assert res["ml_dsa_65_verified"] is True  # PQ alone is not enough


@needs_pq
def test_bad_ed25519_signature_fails(posture, keys):
    env = _sign(posture, keys)
    sig = bytearray(base64.b64decode(env["signatures"]["Ed25519"]["signature_b64"]))
    sig[0] ^= 0x01
    env["signatures"]["Ed25519"]["signature_b64"] = base64.b64encode(bytes(sig)).decode()
    res = _verify(env, keys)
    assert res["valid"] is False
    assert res["ed25519_verified"] is False
    assert res["ml_dsa_65_verified"] is True


@needs_pq
def test_wrong_ed25519_pinned_key_fails(posture, keys):
    env = _sign(posture, keys)
    res = _verify(env, keys, ed=keys["ed2_pub"])
    assert res["valid"] is False
    assert res["ed25519_verified"] is False


@needs_pq
def test_ed25519_signature_wrong_length_fails(posture, keys):
    env = _sign(posture, keys)
    env["signatures"]["Ed25519"]["signature_b64"] = base64.b64encode(b"short").decode()
    res = _verify(env, keys)
    assert res["valid"] is False
    assert "invalid_signature_length:Ed25519" in res["errors"]


# --- ML-DSA-65 missing / bad ------------------------------------------------

@needs_pq
def test_missing_mldsa65_signature_fails(posture, keys):
    env = _sign(posture, keys)
    del env["signatures"]["ML-DSA-65"]
    res = _verify(env, keys)
    assert res["valid"] is False
    assert "missing_signature:ML-DSA-65" in res["errors"]
    assert res["ed25519_verified"] is True  # classical alone is not enough


@needs_pq
def test_bad_mldsa65_signature_fails(posture, keys):
    env = _sign(posture, keys)
    sig = bytearray(base64.b64decode(env["signatures"]["ML-DSA-65"]["signature_b64"]))
    sig[100] ^= 0x80
    env["signatures"]["ML-DSA-65"]["signature_b64"] = base64.b64encode(bytes(sig)).decode()
    res = _verify(env, keys)
    assert res["valid"] is False
    assert res["ml_dsa_65_verified"] is False
    assert res["ed25519_verified"] is True


@needs_pq
def test_wrong_mldsa65_pinned_key_fails(posture, keys):
    env = _sign(posture, keys)
    res = _verify(env, keys, ml=keys["ml2_pub"])
    assert res["valid"] is False
    assert res["ml_dsa_65_verified"] is False


@needs_pq
def test_mldsa_signature_swapped_with_other_key_fails(posture, keys):
    other = pq.sign_posture(
        posture, ed25519_private_key_path=str(keys["ed"]), mldsa65_private_key_path=str(keys["ml2"])
    )
    env = _sign(posture, keys)
    env["signatures"]["ML-DSA-65"] = other["signatures"]["ML-DSA-65"]
    res = _verify(env, keys)
    assert res["valid"] is False


@needs_pq
def test_downgrade_to_classical_only_mode_fails(posture, keys):
    env = _sign(posture, keys)
    env["hybrid_mode"] = "ed25519_only"
    env["required_signatures"] = ["Ed25519"]
    del env["signatures"]["ML-DSA-65"]
    assert _verify(env, keys)["valid"] is False


@needs_pq
def test_embedded_public_keys_are_not_trusted(posture, keys):
    """An attacker re-signing with their own keys cannot pass pinned verification."""
    forged = pq.sign_posture(
        posture, ed25519_private_key_path=str(keys["ed2"]), mldsa65_private_key_path=str(keys["ml2"])
    )
    assert _verify(forged, keys)["valid"] is False


# --- no fake PQ -------------------------------------------------------------

def test_missing_openssl_fails_closed(posture, monkeypatch, tmp_path):
    monkeypatch.setenv(pq.ENV_OPENSSL_BIN, str(tmp_path / "no-such-openssl"))
    caps = pq.openssl_capabilities()
    assert caps["hybrid_pq_available"] is False
    with pytest.raises(pq.PQUnavailableError):
        pq.sign_posture(posture, ed25519_private_key_path="x", mldsa65_private_key_path="y")
    res = pq.verify_envelope({}, ed25519_public_key_pem=b"", mldsa65_public_key_pem=b"")
    assert res["valid"] is False
    assert any("hybrid_pq_unavailable" in e or "openssl" in e for e in res["errors"])


def test_openssl_without_mldsa_fails_closed(posture, monkeypatch, tmp_path):
    fake = tmp_path / "openssl"
    fake.write_text(
        "#!/bin/sh\n"
        "case \"$1\" in\n"
        "  version) echo 'OpenSSL 3.0.15 3 Sep 2024';;\n"
        "  list) echo '  { 1.3.101.112, ED25519 } @ default';;\n"
        "  *) exit 1;;\n"
        "esac\n"
    )
    fake.chmod(0o755)
    monkeypatch.setenv(pq.ENV_OPENSSL_BIN, str(fake))
    caps = pq.openssl_capabilities()
    assert caps["ed25519"] is True
    assert caps["ml_dsa_65"] is False
    assert caps["hybrid_pq_available"] is False
    with pytest.raises(pq.PQUnavailableError):
        pq.sign_posture(posture, ed25519_private_key_path="x", mldsa65_private_key_path="y")


@needs_pq
def test_signing_with_wrong_key_type_fails(posture, keys):
    # Ed25519 key supplied where ML-DSA-65 is required: signature length check fails closed.
    with pytest.raises(pq.PQPostureError):
        pq.sign_posture(
            posture, ed25519_private_key_path=str(keys["ed"]), mldsa65_private_key_path=str(keys["ed2"])
        )


@needs_pq
def test_missing_key_file_fails(posture, keys, tmp_path):
    with pytest.raises(pq.PQConfigurationError):
        pq.sign_posture(
            posture,
            ed25519_private_key_path=str(keys["ed"]),
            mldsa65_private_key_path=str(tmp_path / "missing.pem"),
        )


def test_keys_configured_requires_both():
    assert pq.signing_keys_configured({}) is False
    assert pq.signing_keys_configured({pq.ENV_ED25519_PRIVATE_KEY: "/a"}) is False
    assert pq.signing_keys_configured({pq.ENV_MLDSA65_PRIVATE_KEY: "/b"}) is False
    assert pq.signing_keys_configured(
        {pq.ENV_ED25519_PRIVATE_KEY: "/a", pq.ENV_MLDSA65_PRIVATE_KEY: "/b"}
    ) is True


# --- endpoint ---------------------------------------------------------------

@pytest.fixture
def client(monkeypatch):
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from backend.routers import qualification as q

    app = fastapi.FastAPI()
    app.include_router(q.router, prefix="/api")
    app.dependency_overrides[q.get_current_user] = lambda: {"id": "test", "role": "admin"}

    fixed = {
        "generated_at": "2026-12-24T04:00:00+00:00",
        "kernel_bpf_touched": False,
        "pinned_catalogs": {"mitre_attack": {"verified": True}},
    }

    async def fake_collect():
        return copy.deepcopy(fixed)

    monkeypatch.setattr(q, "collect_qualification_posture", fake_collect)
    monkeypatch.delenv(pq.ENV_ED25519_PRIVATE_KEY, raising=False)
    monkeypatch.delenv(pq.ENV_MLDSA65_PRIVATE_KEY, raising=False)
    return TestClient(app), fixed


def test_endpoint_default_backwards_compatible_without_keys(client):
    c, fixed = client
    r = c.get("/api/seraph/qualification/posture")
    assert r.status_code == 200
    assert r.json() == fixed
    r2 = c.get("/api/seraph/qualification/posture?sign=false")
    assert r2.status_code == 200
    assert r2.json() == fixed


def test_endpoint_default_backwards_compatible_with_keys(client, keys, monkeypatch):
    c, fixed = client
    monkeypatch.setenv(pq.ENV_ED25519_PRIVATE_KEY, str(keys["ed"]))
    monkeypatch.setenv(pq.ENV_MLDSA65_PRIVATE_KEY, str(keys["ml"]))
    r = c.get("/api/seraph/qualification/posture")
    assert r.status_code == 200
    assert r.json() == fixed
    assert "signatures" not in r.json()


def test_endpoint_sign_without_keys_fails_closed(client):
    c, _ = client
    r = c.get("/api/seraph/qualification/posture?sign=true")
    assert r.status_code == 409
    assert r.json()["detail"]["error"] == "pq_posture_signing_not_configured"


def test_endpoint_sign_with_only_one_key_fails_closed(client, keys, monkeypatch):
    c, _ = client
    monkeypatch.setenv(pq.ENV_ED25519_PRIVATE_KEY, str(keys["ed"]))
    r = c.get("/api/seraph/qualification/posture?sign=true")
    assert r.status_code == 409


@needs_pq
def test_endpoint_signed_envelope_export(client, keys, monkeypatch):
    c, fixed = client
    monkeypatch.setenv(pq.ENV_ED25519_PRIVATE_KEY, str(keys["ed"]))
    monkeypatch.setenv(pq.ENV_MLDSA65_PRIVATE_KEY, str(keys["ml"]))
    r = c.get("/api/seraph/qualification/posture?sign=true")
    assert r.status_code == 200, r.text
    env = r.json()
    assert env["posture"] == fixed
    assert set(env["signatures"]) == {"Ed25519", "ML-DSA-65"}
    assert _verify(env, keys)["valid"] is True
    env["posture"]["kernel_bpf_touched"] = True
    assert _verify(env, keys)["valid"] is False


@needs_pq
def test_endpoint_sign_with_bad_key_path_returns_503(client, keys, monkeypatch, tmp_path):
    c, _ = client
    monkeypatch.setenv(pq.ENV_ED25519_PRIVATE_KEY, str(keys["ed"]))
    monkeypatch.setenv(pq.ENV_MLDSA65_PRIVATE_KEY, str(tmp_path / "nope.pem"))
    r = c.get("/api/seraph/qualification/posture?sign=true")
    assert r.status_code == 503


def test_endpoint_requires_auth():
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from backend.routers import qualification as q

    app = fastapi.FastAPI()
    app.include_router(q.router, prefix="/api")
    c = TestClient(app)
    assert c.get("/api/seraph/qualification/posture").status_code in (401, 403)
    assert c.get("/api/seraph/qualification/posture?sign=true").status_code in (401, 403)


# --- offline CLI helper -----------------------------------------------------

@needs_pq
def test_cli_sign_and_verify(posture, keys, tmp_path, monkeypatch):
    inp = tmp_path / "posture.json"
    out = tmp_path / "envelope.json"
    inp.write_text(json.dumps(posture))
    edp = tmp_path / "ed.pub"
    mlp = tmp_path / "ml.pub"
    edp.write_bytes(keys["ed_pub"])
    mlp.write_bytes(keys["ml_pub"])
    monkeypatch.setenv(pq.ENV_ED25519_PRIVATE_KEY, str(keys["ed"]))
    monkeypatch.setenv(pq.ENV_MLDSA65_PRIVATE_KEY, str(keys["ml"]))
    assert pq._main(["sign", "--in", str(inp), "--out", str(out)]) == 0
    assert pq._main(["verify", "--envelope", str(out), "--ed25519-pub", str(edp), "--mldsa65-pub", str(mlp)]) == 0
    env = json.loads(out.read_text())
    env["posture"]["kernel_bpf_touched"] = True
    out.write_text(json.dumps(env))
    assert pq._main(["verify", "--envelope", str(out), "--ed25519-pub", str(edp), "--mldsa65-pub", str(mlp)]) == 1

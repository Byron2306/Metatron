"""
SERAPH Phase 3 Conformance Suite -- Knowledge Graphs, Deception Orchestration,
ARDA Kernel Observability (User-Space), and GUAC Supply-Chain Intelligence.

Covers all 4 Phase 3 blueprints:
  #1  OpenCTI   -> World Model & Intelligence Provenance
  #6  T-Pot     -> Deception Orchestration
  #8  Tetragon  -> ARDA Kernel Observability (strictly user-space)
  #12 GUAC      -> Supply-Chain Relationship Intelligence
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import time
import pytest

_BACKEND_DIR = str(Path(__file__).resolve().parent.parent / "backend")
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from backend.services.stix_world_graph import (
    MAX_UNVETTED_FEED_CONFIDENCE,
    STIX_21_NAMESPACE,
    StixObjectType,
    StixRelationType,
    check_sharing_allowed,
    stix_standard_id,
    validate_cti_ingestion,
)
from backend.services.world_model import WorldModelService
from backend.services.mcp_server import filter_world_entities_for_mcp
from backend.services.deception_orchestrator import (
    ComposeIsolationValidator,
    PortBudgetValidator,
    SignedDeceptionForwarder,
)
from backend.deception_engine import (
    validate_deception_compose_profiles,
    validate_deception_port_budget,
)
from backend.services.arda_tracing_policy import (
    ArdaTracingPolicyCompiler,
    KernelRingBufferEventDecoder,
    compute_exec_id,
)
from backend.services.kernel_policy_projection import KernelPolicyProjectionService
from backend.services.process_lineage_service import ProcessLineageService
from backend.services.kernel_audit_tailer import KernelAuditTailer
from backend.services.kernel_signal_adapter import KernelSignalAdapterService
from backend.services.guac_supply_chain import GuacSupplyChainGraph
from backend.services.policy_engine import PolicyEngine
from backend.container_security import EnhancedContainerSecurityManager

REPO_ROOT = Path(__file__).resolve().parent.parent


# =====================================================================
# Blueprint #1: OpenCTI -> World Model & Intelligence Provenance
# =====================================================================

def test_opencti_stix_uuidv5_deduplication_and_multi_source_confidence():
    wm = WorldModelService()
    id_suricata = stix_standard_id("indicator", "  185.220.101.42  ")
    id_zeek = stix_standard_id("indicator", "185.220.101.42")
    assert id_suricata == id_zeek
    assert id_suricata.startswith("indicator--")
    assert str(STIX_21_NAMESPACE) == "00abedb4-aa42-466c-9c01-fed23315a9b7"

    e1 = wm.upsert_stix_entity(
        stix_type=StixObjectType.INDICATOR.value,
        canonical_key="185.220.101.42",
        entity_type="endpoint",
        attributes={"ip": "185.220.101.42"},
        marking_refs=["marking-definition--tlp-amber-strict", "marking-definition--pap-green"],
        confidence=70,
        source_ref="identity--seraph-suricata",
        observation_ids=["obs_suri_001"],
        decay_model="ip-c2-fast",
    )
    e2 = wm.upsert_stix_entity(
        stix_type=StixObjectType.INDICATOR.value,
        canonical_key=" 185.220.101.42 ",
        entity_type="endpoint",
        attributes={"asn": "AS12345"},
        marking_refs=["marking-definition--tlp-amber-strict"],
        confidence=75,
        source_ref="identity--seraph-zeek",
        observation_ids=["obs_zeek_002"],
        decay_model="ip-c2-fast",
    )
    assert e1.id == e2.id
    assert e2.confidence > 75
    assert set(e2.provenance["observation_ids"]) == {"obs_suri_001", "obs_zeek_002"}
    assert set(e2.provenance["corroborating_sources"]) == {
        "identity--seraph-suricata",
        "identity--seraph-zeek",
    }
    assert e2.attributes["ip"] == "185.220.101.42"
    assert e2.attributes["asn"] == "AS12345"


def test_opencti_tlp_pap_fail_closed_and_mcp_filter():
    # Missing TLP -> fail-closed deny
    assert not check_sharing_allowed([], destination_scope="public").allowed
    assert not check_sharing_allowed(["marking-definition--pap-green"], destination_scope="mcp_internal").allowed

    # TLP:RED blocked from external/partner/organization_internal, allowed for incident owner
    assert not check_sharing_allowed(["marking-definition--tlp-red"], destination_scope="mcp_external").allowed
    assert not check_sharing_allowed(["marking-definition--tlp-red"], destination_scope="organization_internal").allowed
    assert check_sharing_allowed(["marking-definition--tlp-red"], destination_scope="internal_incident_owner").allowed

    # TLP:AMBER+STRICT blocked from mcp_external, allowed for organization_internal
    assert not check_sharing_allowed(["marking-definition--tlp-amber-strict"], destination_scope="mcp_external").allowed
    assert check_sharing_allowed(["marking-definition--tlp-amber-strict"], destination_scope="organization_internal").allowed

    # PAP:RED forbids active_external_probe even if TLP:CLEAR
    pap_dec = check_sharing_allowed(
        ["marking-definition--tlp-clear", "marking-definition--pap-red"],
        destination_scope="public",
        action_class="active_external_probe",
    )
    assert not pap_dec.allowed

    wm = WorldModelService()
    e_green = wm.upsert_stix_entity(
        stix_type="indicator",
        canonical_key="safe-green.example",
        marking_refs=["marking-definition--tlp-green"],
    )
    e_strict = wm.upsert_stix_entity(
        stix_type="indicator",
        canonical_key="secret-strict.example",
        marking_refs=["marking-definition--tlp-amber-strict"],
    )
    res = filter_world_entities_for_mcp([e_green, e_strict], destination_scope="mcp_external")
    assert len(res["allowed"]) == 1 and res["allowed"][0].id == e_green.id
    assert len(res["denied"]) == 1 and res["denied"][0]["id"] == e_strict.id


def test_opencti_unvetted_cti_feed_confidence_cap_and_tlp_validation():
    ok, _, _ = validate_cti_ingestion(
        marking_refs=[],
        confidence=95,
        feed_trust_tier="unvetted_public",
    )
    assert not ok

    wm = WorldModelService()
    with pytest.raises(ValueError, match="missing valid TLP"):
        wm.upsert_stix_entity(
            stix_type="indicator",
            canonical_key="unmarked-feed.bad",
            marking_refs=["marking-definition--pap-clear"],
            confidence=99,
            feed_trust_tier="unvetted_public",
        )

    ent = wm.upsert_stix_entity(
        stix_type="indicator",
        canonical_key="public-feed-ioc.bad",
        marking_refs=["marking-definition--tlp-clear"],
        confidence=98,
        feed_trust_tier="unvetted_public",
    )
    assert ent.confidence == MAX_UNVETTED_FEED_CONFIDENCE


def test_opencti_bitemporal_windows_sro_edges_and_bundle_export():
    wm = WorldModelService()
    t0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
    t1 = datetime(2026, 12, 15, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 22, tzinfo=timezone.utc)

    ind = wm.upsert_stix_entity(
        stix_type="indicator",
        canonical_key="c2-expired.example",
        marking_refs=["marking-definition--tlp-green"],
        valid_from=t0,
        valid_until=t1,
    )
    camp = wm.upsert_stix_entity(
        stix_type="campaign",
        canonical_key="op-winter-mesh",
        entity_type="campaign",
        marking_refs=["marking-definition--tlp-green"],
        valid_from=t0,
        valid_until=t2 + timedelta(days=30),
    )
    edge = wm.upsert_stix_edge(
        source_id=ind.id,
        target_id=camp.id,
        relation=StixRelationType.INDICATES.value,
        confidence=88,
        marking_refs=["marking-definition--tlp-green"],
        start_time=t0,
        stop_time=t1,
        observation_ids=["obs_01"],
    )
    assert edge.stix_id.startswith("relationship--")

    mid = datetime(2026, 12, 10, tzinfo=timezone.utc)
    active_mid = wm.query_entities_at(as_of=mid)
    assert {e.id for e in active_mid} == {ind.id, camp.id}

    active_late = wm.query_entities_at(as_of=t2)
    assert {e.id for e in active_late} == {camp.id}

    bundle_mid = wm.export_stix_bundle(destination_scope="mcp_external", as_of=mid)
    assert bundle_mid["spec_version"] == "2.1"
    assert len(bundle_mid["objects"]) == 3  # 2 entities + 1 SRO edge


# =====================================================================
# Blueprint #6: T-Pot -> Deception Orchestration
# =====================================================================

def test_tpot_port_budget_validator_blocks_reserved_and_collisions():
    validator = PortBudgetValidator()
    for reserved in (22, 8101, 8094, 8766, 27017, 6379):
        res = validator.validate_port(reserved, decoy_name="decoy-test")
        assert not res.allowed, f"Reserved port {reserved} must be blocked"

    assert not validator.validate_port(80, decoy_name="decoy-priv").allowed
    assert validator.allocate_port(2222, decoy_name="decoy-ssh").allowed
    # Second decoy on same port blocked
    dup = validator.allocate_port(2222, decoy_name="decoy-other")
    assert not dup.allowed
    # Seam helper on deception_engine.py
    seam_res = validate_deception_port_budget(8101, decoy_name="decoy-bad")
    assert not seam_res["allowed"]


def test_tpot_compose_deception_profiles_file_passes_strict_isolation():
    compose_path = REPO_ROOT / "docker-compose.deception-profiles.yml"
    assert compose_path.exists()
    report = ComposeIsolationValidator().validate_yaml_file(compose_path)
    assert report.valid, f"Violations: {report.violations}"
    assert "decoy-ssh-cowrie" in report.checked_services
    assert "decoy-http-tanner" in report.checked_services
    assert "decoy-telemetry-forwarder" in report.checked_services
    assert report.profile_memory_mb["deception-minimal"] <= 512

    seam_report = validate_deception_compose_profiles(str(compose_path))
    assert seam_report["valid"] is True


def test_tpot_compose_isolation_validator_fails_closed_on_unsafe_specs():
    unsafe_doc = {
        "networks": {"open_net": {"driver": "bridge"}},  # missing internal: true
        "services": {
            "bad-honeypot": {
                "image": "cowrie/cowrie:latest",
                # missing profiles (would be default-on!)
                "network_mode": "host",
                "networks": ["open_net"],
                "read_only": False,
                "volumes": ["/var/run/docker.sock:/var/run/docker.sock", "/etc:/host_etc"],
                "ports": ["8101:8101"],
            }
        },
    }
    report = ComposeIsolationValidator().validate_spec(unsafe_doc)
    assert not report.valid
    joined = "\n".join(report.violations)
    assert "internal: true" in joined
    assert "profiles" in joined
    assert "network_mode: host" in joined
    assert "docker.sock" in joined
    assert "8101" in joined


def test_tpot_signed_deception_forwarder_hmac_replay_and_policy_corroboration():
    fwd = SignedDeceptionForwarder({"decoy-ssh-01": "test-hmac-secret-phase3-key"})
    now = int(time.time())
    env = fwd.build_signed_envelope(
        sensor_id="decoy-ssh-01",
        sensor_config_version="2026.12.22-r1",
        event={"source_ip": "198.51.100.77", "dest_port": 2222, "decoy_type": "ssh_cowrie"},
        timestamp=str(now),
        nonce="nonce_unique_abcdef123456",
    )
    obs = fwd.verify_and_normalize(env, now_ts=now)
    assert obs["deception_only"] is True
    assert obs["requires_policy_corroboration"] is True
    assert obs["direct_soar_containment_allowed"] is False
    assert obs["sensor_id"] == "decoy-ssh-01"
    assert obs["sensor_config_version"] == "2026.12.22-r1"

    # Replay must fail closed
    with pytest.raises(PermissionError, match="Replayed"):
        fwd.verify_and_normalize(env, now_ts=now)

    # Tampered signature must fail closed
    bad_env = env.model_copy(update={"nonce": "nonce_other_1234567890", "signature": "00" * 32})
    with pytest.raises(PermissionError, match="Invalid"):
        fwd.verify_and_normalize(bad_env, now_ts=now)


# =====================================================================
# Blueprint #8: Tetragon -> ARDA Kernel Observability (User-Space Only)
# =====================================================================

def test_tetragon_arda_tracing_policy_compilation_and_sync_async_split():
    policy_path = REPO_ROOT / "backend/config/arda_tracing_policy_default.yaml"
    assert policy_path.exists()

    kp_svc = KernelPolicyProjectionService()
    bundle = kp_svc.compile_tracing_policy(policy_path)
    assert bundle.policy_name == "protect-seraph-secrets-and-exec"
    assert bundle.generation == "gen16"
    assert bundle.scope == 3260
    assert bundle.runtime_target == "arda_ring0_bpf_lsm"
    assert bundle.second_ebpf_runtime is False
    assert len(bundle.sync_in_kernel_rules) == 2
    assert len(bundle.async_userspace_rules) == 1
    assert bundle.sync_in_kernel_rules[0].hook == "bprm_check_security"
    assert bundle.sync_in_kernel_rules[0].errno_or_signal == -13
    assert len(bundle.sync_in_kernel_rules[0].resolved_inode_targets) >= 1
    assert bundle.sync_in_kernel_rules[1].action == "Sigkill"
    assert bundle.async_userspace_rules[0].enforcement_mode == "async_userspace_telemetry"
    assert len(bundle.bundle_sha256) == 64


def test_tetragon_arda_policy_measurement_and_quorum_attestation_fail_closed():
    compiler = ArdaTracingPolicyCompiler()
    bundle = compiler.compile_yaml_file(REPO_ROOT / "backend/config/arda_tracing_policy_default.yaml")
    secret = "arda-phase3-test-witness-key"

    # Unattested dynamic bundle must be rejected
    ok, msg = compiler.verify_bundle_attestation(bundle, witness_secret=secret)
    assert not ok and "quorum" in msg.lower()

    # Single signer cannot form quorum
    with pytest.raises(ValueError, match="at least 2 distinct signers"):
        compiler.measure_and_sign_bundle(bundle, witness_secret=secret, quorum_signers=["lenovo"])

    # Valid 2-signer quorum attestation verifies
    signed = compiler.measure_and_sign_bundle(
        bundle,
        witness_secret=secret,
        quorum_signers=["lenovo-ring0", "acer-phase4-verifier"],
    )
    ok_signed, _ = compiler.verify_bundle_attestation(signed, witness_secret=secret)
    assert ok_signed

    # Tampering any rule invalidates digest/attestation
    tampered = signed.model_copy(update={"scope": 9999})
    ok_tampered, msg_t = compiler.verify_bundle_attestation(tampered, witness_secret=secret)
    assert not ok_tampered and "mismatch" in msg_t.lower()


def test_tetragon_arda_exec_id_fixes_pid_reuse_and_audit_tailer():
    exec_a = compute_exec_id(host_id="debian", pid=4242, start_time_ns=1000001, binary_path="/usr/bin/python3")
    exec_b = compute_exec_id(host_id="debian", pid=4242, start_time_ns=2000002, binary_path="/tmp/evil")
    assert exec_a != exec_b

    parent_exec = compute_exec_id(host_id="debian", pid=100, start_time_ns=500, binary_path="/usr/sbin/sshd")
    lineage_svc = ProcessLineageService()
    lineage_svc.register_exec_lineage(
        exec_id=parent_exec, parent_exec_id="", pid=100, start_time_ns=500, binary_path="/usr/sbin/sshd"
    )
    lineage_svc.register_exec_lineage(
        exec_id=exec_a, parent_exec_id=parent_exec, pid=4242, start_time_ns=1000001, binary_path="/usr/bin/python3"
    )
    lineage_svc.register_exec_lineage(
        exec_id=exec_b, parent_exec_id=exec_a, pid=4242, start_time_ns=2000002, binary_path="/tmp/evil"
    )
    chain = lineage_svc.get_ancestry_chain(exec_b)
    assert [c["exec_id"] for c in chain] == [exec_b, exec_a, parent_exec]

    tailer = KernelAuditTailer()
    parsed = tailer.parse_audit_line_with_exec_id(
        'type=SYSCALL msg=audit(1766440000.1:42): arch=c000003e syscall=59 pid=4242 ppid=100 exe="/usr/bin/curl"',
        host_id="debian",
        start_time_ns=3000003,
        parent_start_time_ns=500,
    )
    assert parsed is not None
    assert parsed["event_type"] == "exec"
    assert parsed["exec_id"].startswith("exec:")
    assert parsed["parent_exec_id"].startswith("exec:")
    assert parsed["exec_id"] != parsed["parent_exec_id"]


def test_tetragon_arda_ring_buffer_decoder_and_async_signal_adapter():
    decoder = KernelRingBufferEventDecoder()
    sync_evt = decoder.decode_frame({
        "host_id": "debian",
        "pid": 5100,
        "ppid": 100,
        "start_time_ns": 90001,
        "parent_start_time_ns": 500,
        "binary_path": "/usr/bin/cat",
        "target_path": "/etc/arda/policy.json",
        "hook": "file_open",
        "action": "Override(-EACCES)",
    })
    async_evt = decoder.decode_frame({
        "host_id": "debian",
        "pid": 5101,
        "ppid": 100,
        "start_time_ns": 90002,
        "parent_start_time_ns": 500,
        "binary_path": "/usr/bin/curl",
        "hook": "socket_connect",
        "action": "Audit",
    })
    adapter = KernelSignalAdapterService()
    sync_enriched = adapter.enrich_async_kernel_event(sync_evt)
    async_enriched = adapter.enrich_async_kernel_event(async_evt)

    assert sync_enriched["enforced_synchronously_in_kernel"] is True
    assert sync_enriched["async_enrichment_lane"] == "post_deny_forensics"
    assert async_enriched["enforced_synchronously_in_kernel"] is False
    assert async_enriched["async_enrichment_lane"] == "async_telemetry_observation"


# =====================================================================
# Blueprint #12: GUAC -> Supply-Chain Relationship Intelligence
# =====================================================================

def _sample_cyclonedx_sbom() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "metadata": {
            "component": {
                "bom-ref": "edgebox-img",
                "purl": "pkg:oci/edgebox@sha256:9c41abcdef0123456789",
            }
        },
        "components": [
            {"bom-ref": "fastapi", "purl": "pkg:pypi/fastapi@0.115.0"},
            {"bom-ref": "openssl", "purl": "pkg:deb/debian/openssl@3.0.15"},
        ],
        "dependencies": [
            {"ref": "edgebox-img", "dependsOn": ["fastapi"]},
            {"ref": "fastapi", "dependsOn": ["openssl"]},
        ],
    }


def test_guac_cyclonedx_spdx_trivy_and_transitive_blast_radius():
    g = GuacSupplyChainGraph()
    rec = g.ingest_cyclonedx_sbom(_sample_cyclonedx_sbom())
    assert rec.sbom_format == "CycloneDX-1.6"

    g.ingest_spdx_sbom({
        "spdxVersion": "SPDX-2.3",
        "packages": [
            {"SPDXID": "SPDXRef-App", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:oci/seraph-api@sha256:aaaa"}]},
            {"SPDXID": "SPDXRef-Lib", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:deb/debian/openssl@3.0.15"}]},
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-App", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Lib"}
        ],
    })
    g.ingest_trivy_scan({
        "Results": [{
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-9999",
                "Severity": "CRITICAL",
                "PkgIdentifier": {"PURL": "pkg:deb/debian/openssl@3.0.15"},
                "FixedVersion": "3.0.16",
            }]
        }]
    })
    g.link_deployment("pkg:oci/edgebox@sha256:9c41abcdef0123456789", "debian", service_name="edgebox")
    g.link_deployment("pkg:oci/seraph-api@sha256:aaaa", "acer", service_name="seraph-api")

    blast = g.query_cve_blast_radius("CVE-2026-9999")
    assert blast.exposed_hosts == ["acer", "debian"]
    assert blast.effective_exposed_hosts == ["acer", "debian"]
    assert "edgebox" in blast.effective_exposed_services
    assert blast.dependency_paths["pkg:oci/edgebox@sha256:9c41abcdef0123456789"] == [
        "pkg:oci/edgebox@sha256:9c41abcdef0123456789",
        "pkg:pypi/fastapi@0.115.0",
        "pkg:deb/debian/openssl@3.0.15",
    ]


def test_guac_vex_suppresses_non_exploitable_cves_and_validates_justification():
    g = GuacSupplyChainGraph()
    g.ingest_cyclonedx_sbom(_sample_cyclonedx_sbom())
    g.ingest_vuln(cve_id="CVE-2026-1234", pkg_purl="pkg:deb/debian/openssl@3.0.15", severity="CRITICAL")
    g.link_deployment("pkg:oci/edgebox@sha256:9c41abcdef0123456789", "debian", service_name="edgebox")

    # Missing justification for not_affected must fail closed
    with pytest.raises(ValueError, match="justification"):
        g.ingest_vex(
            cve_id="CVE-2026-1234",
            artifact_or_pkg_purl="pkg:oci/edgebox@sha256:9c41abcdef0123456789",
            status="not_affected",
        )

    g.ingest_vex(
        cve_id="CVE-2026-1234",
        artifact_or_pkg_purl="pkg:oci/edgebox@sha256:9c41abcdef0123456789",
        status="not_affected",
        justification="vulnerable_code_not_in_execute_path",
    )
    blast = g.query_cve_blast_radius("CVE-2026-1234")
    assert blast.exposed_hosts == ["debian"]
    assert blast.effective_exposed_hosts == []
    assert blast.suppressed_by_vex is True


def test_guac_slsa_digest_verification_and_policy_engine_bridge():
    g = GuacSupplyChainGraph()
    art = "pkg:oci/edgebox@sha256:9c41abcdef0123456789"
    g.ingest_cyclonedx_sbom(_sample_cyclonedx_sbom())
    g.link_deployment(art, "debian", service_name="edgebox")

    # Mismatched SLSA digest must mark verified=False
    bad_slsa = g.ingest_slsa_attestation(
        artifact_purl=art,
        subject_digest="sha256:00000000000000000000",
        builder="github-actions",
        verified=True,
    )
    assert bad_slsa.verified is False

    # Valid SLSA digest verifies
    good_slsa = g.ingest_slsa_attestation(
        artifact_purl=art,
        subject_digest="sha256:9c41abcdef0123456789",
        builder="github-actions",
        verified=True,
    )
    assert good_slsa.verified is True

    # Add active critical CVE -> PolicyEngine escalates to two_person_approval
    g.ingest_vuln(cve_id="CVE-2026-5555", pkg_purl="pkg:pypi/fastapi@0.115.0", severity="CRITICAL")
    posture = g.compute_host_posture("debian")
    assert posture.effective_critical_cves == ["CVE-2026-5555"]
    assert posture.supply_chain_risk_delta >= 0.35

    pe = PolicyEngine()
    decision = pe.evaluate_with_supply_chain_posture(base_risk_score=0.55, host_posture=posture)
    assert decision["recommended_tier"] == "two_person_approval"
    assert decision["adjusted_risk_score"] >= 0.90


def test_guac_world_model_and_container_security_seam_integration():
    mgr = EnhancedContainerSecurityManager()
    g = mgr.get_guac_graph()
    g.ingest_cyclonedx_sbom(_sample_cyclonedx_sbom())
    g.ingest_vuln(cve_id="CVE-2026-7777", pkg_purl="pkg:pypi/fastapi@0.115.0", severity="HIGH")
    g.link_deployment("pkg:oci/edgebox@sha256:9c41abcdef0123456789", "debian", service_name="edgebox")

    blast = mgr.query_supply_chain_blast_radius("CVE-2026-7777")
    assert blast["effective_exposed_hosts"] == ["debian"]

    wm = WorldModelService()
    counts = g.bridge_to_world_model(wm)
    assert counts["entities_upserted"] >= 3
    assert counts["edges_upserted"] >= 2
    bundle = wm.export_stix_bundle(destination_scope="organization_internal")
    assert len(bundle["objects"]) >= 5

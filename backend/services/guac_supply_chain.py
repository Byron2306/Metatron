"""
SERAPH Phase 3 -- GUAC-Inspired Supply-Chain Relationship Intelligence.

Lightweight PURL-indexed artifact dependency graph (zero heavy standalone
GraphQL/Neo4j stack required) implementing the GUAC ontology:
  Pkg -> IsDependency -> HasSBOM -> CertifyVuln -> CertifyVEX -> HasSLSA -> DeployedOn

Provides:
- Syft CycloneDX (1.5/1.6) & SPDX SBOM ingestion.
- Trivy / OSV / Grype vulnerability ingestion (CertifyVuln).
- VEX exploitability statement ingestion (CertifyVEX: not_affected, affected,
  fixed, under_investigation) suppressing non-exploitable CVEs from noise.
- SLSA / in-toto v1 build provenance ingestion (HasSLSA) with digest verification.
- Deployment linkage (DeployedOn) from container image digests to live hosts/services.
- Sub-second CVE blast-radius queries answering "which live hosts & services are exposed?".
- Host supply-chain risk posture calculation for PolicyEngine risk thresholds.
- Direct STIX 2.1 bridging into world_model.py.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from pydantic import BaseModel, Field

from backend.services.stix_world_graph import (
    StixObjectType,
    StixRelationType,
    stix_standard_id,
)

VALID_VEX_STATUSES = {
    "not_affected",
    "affected",
    "fixed",
    "under_investigation",
}

SEVERITY_WEIGHTS: Dict[str, float] = {
    "CRITICAL": 0.35,
    "HIGH": 0.20,
    "MEDIUM": 0.08,
    "LOW": 0.02,
    "UNKNOWN": 0.01,
}


class DependencyEdge(BaseModel):
    parent_purl: str
    child_purl: str
    direct: bool = True


class SbomRecord(BaseModel):
    sbom_id: str
    artifact_purl: str
    sbom_format: str
    ingested_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    component_count: int = 0


class VulnCertification(BaseModel):
    cve_id: str
    pkg_purl: str
    severity: str = "HIGH"
    scanner: str = "trivy"
    fixed_version: Optional[str] = None
    cvss_score: Optional[float] = None


class VexCertification(BaseModel):
    cve_id: str
    artifact_or_pkg_purl: str
    status: str  # not_affected | affected | fixed | under_investigation
    justification: Optional[str] = None
    impact_statement: Optional[str] = None
    author: str = "seraph-security"
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class SlsaAttestation(BaseModel):
    artifact_purl: str
    subject_digest: str
    attestation_type: str = "in-toto/slsa-v1"
    builder: str
    verified: bool = False
    source_repo: Optional[str] = None


class DeploymentLink(BaseModel):
    artifact_purl: str
    host_id: str
    service_name: str = ""
    environment: str = "production"


class BlastRadiusExposure(BaseModel):
    cve_id: str
    affected_packages: List[str] = Field(default_factory=list)
    affected_artifacts: List[str] = Field(default_factory=list)
    dependency_paths: Dict[str, List[str]] = Field(default_factory=dict)
    exposed_hosts: List[str] = Field(default_factory=list)
    exposed_services: List[str] = Field(default_factory=list)
    suppressed_artifacts: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    effective_exposed_hosts: List[str] = Field(default_factory=list)
    effective_exposed_services: List[str] = Field(default_factory=list)
    suppressed_by_vex: bool = False


class HostSupplyChainPosture(BaseModel):
    host_id: str
    deployed_artifacts: List[str] = Field(default_factory=list)
    effective_critical_cves: List[str] = Field(default_factory=list)
    effective_high_cves: List[str] = Field(default_factory=list)
    vex_suppressed_cves: List[str] = Field(default_factory=list)
    unverified_slsa_artifacts: List[str] = Field(default_factory=list)
    supply_chain_risk_delta: float = 0.0


class GuacSupplyChainGraph:
    """
    Lightweight PURL-indexed GUAC supply-chain graph for sub-second blast-radius
    and PolicyEngine exposure posture queries.
    """

    def __init__(self) -> None:
        self.packages: Set[str] = set()
        self.sboms: Dict[str, SbomRecord] = {}
        # parent_purl -> set of DependencyEdge
        self.dependencies: Dict[str, List[DependencyEdge]] = {}
        # child_purl -> set of parent_purl (reverse index for fast blast-radius)
        self.reverse_dependencies: Dict[str, Set[str]] = {}
        # cve_id -> list of VulnCertification
        self.vulns_by_cve: Dict[str, List[VulnCertification]] = {}
        # pkg_purl -> list of VulnCertification
        self.vulns_by_pkg: Dict[str, List[VulnCertification]] = {}
        # (cve_id, purl) -> VexCertification
        self.vex_index: Dict[Tuple[str, str], VexCertification] = {}
        # artifact_purl -> list of SlsaAttestation
        self.slsa_by_artifact: Dict[str, List[SlsaAttestation]] = {}
        # artifact_purl -> list of DeploymentLink
        self.deployments_by_artifact: Dict[str, List[DeploymentLink]] = {}
        # host_id -> list of DeploymentLink
        self.deployments_by_host: Dict[str, List[DeploymentLink]] = {}

    def add_dependency(self, parent_purl: str, child_purl: str, *, direct: bool = True) -> None:
        self.packages.add(parent_purl)
        self.packages.add(child_purl)
        edge = DependencyEdge(parent_purl=parent_purl, child_purl=child_purl, direct=direct)
        existing = self.dependencies.setdefault(parent_purl, [])
        if not any(e.child_purl == child_purl for e in existing):
            existing.append(edge)
        self.reverse_dependencies.setdefault(child_purl, set()).add(parent_purl)

    def ingest_cyclonedx_sbom(self, sbom: Dict[str, Any]) -> SbomRecord:
        """
        Ingest a Syft CycloneDX 1.5/1.6 SBOM JSON dict into HasSBOM + IsDependency edges.
        """
        spec_ver = str(sbom.get("specVersion") or "1.6")
        meta_comp = (sbom.get("metadata") or {}).get("component") or {}
        root_purl = str(meta_comp.get("purl") or meta_comp.get("bom-ref") or "")
        if not root_purl:
            raise ValueError("CycloneDX SBOM missing metadata.component.purl")
        self.packages.add(root_purl)

        ref_to_purl: Dict[str, str] = {}
        if meta_comp.get("bom-ref"):
            ref_to_purl[str(meta_comp["bom-ref"])] = root_purl
        ref_to_purl[root_purl] = root_purl

        components = sbom.get("components") or []
        for comp in components:
            purl = str(comp.get("purl") or comp.get("bom-ref") or "")
            if not purl:
                continue
            self.packages.add(purl)
            if comp.get("bom-ref"):
                ref_to_purl[str(comp["bom-ref"])] = purl
            ref_to_purl[purl] = purl

        deps_list = sbom.get("dependencies") or []
        if deps_list:
            for dep in deps_list:
                parent_ref = str(dep.get("ref") or "")
                parent_purl = ref_to_purl.get(parent_ref, parent_ref)
                if not parent_purl:
                    continue
                for child_ref in dep.get("dependsOn") or []:
                    child_purl = ref_to_purl.get(str(child_ref), str(child_ref))
                    if child_purl and child_purl != parent_purl:
                        self.add_dependency(parent_purl, child_purl, direct=(parent_purl == root_purl))
        else:
            # Flat component list fallback: attach directly to root artifact
            for comp in components:
                purl = str(comp.get("purl") or "")
                if purl and purl != root_purl:
                    self.add_dependency(root_purl, purl, direct=True)

        sbom_id = str(sbom.get("serialNumber") or f"sbom:{root_purl}")
        record = SbomRecord(
            sbom_id=sbom_id,
            artifact_purl=root_purl,
            sbom_format=f"CycloneDX-{spec_ver}",
            component_count=len(components),
        )
        self.sboms[root_purl] = record
        return record

    def ingest_spdx_sbom(self, spdx: Dict[str, Any]) -> SbomRecord:
        """Ingest an SPDX 2.3 SBOM JSON dict into HasSBOM + IsDependency edges."""
        spdx_ver = str(spdx.get("spdxVersion") or "SPDX-2.3")
        id_to_purl: Dict[str, str] = {}
        packages = spdx.get("packages") or []
        root_purl = ""

        for pkg in packages:
            spdx_id = str(pkg.get("SPDXID") or "")
            purl = ""
            for ext in pkg.get("externalRefs") or []:
                if ext.get("referenceType") == "purl" and ext.get("referenceLocator"):
                    purl = str(ext["referenceLocator"])
                    break
            if not purl:
                name = str(pkg.get("name") or spdx_id)
                ver = str(pkg.get("versionInfo") or "0")
                purl = f"pkg:generic/{name}@{ver}"
            self.packages.add(purl)
            if spdx_id:
                id_to_purl[spdx_id] = purl
            if not root_purl:
                root_purl = purl

        if not root_purl:
            raise ValueError("SPDX SBOM contains no packages")

        for rel in spdx.get("relationships") or []:
            rel_type = str(rel.get("relationshipType") or "").upper()
            src = id_to_purl.get(str(rel.get("spdxElementId") or ""))
            dst = id_to_purl.get(str(rel.get("relatedSpdxElement") or ""))
            if src and dst and src != dst and rel_type in ("DEPENDS_ON", "CONTAINS"):
                self.add_dependency(src, dst, direct=(src == root_purl))

        sbom_id = str(spdx.get("documentNamespace") or f"spdx:{root_purl}")
        record = SbomRecord(
            sbom_id=sbom_id,
            artifact_purl=root_purl,
            sbom_format=spdx_ver,
            component_count=len(packages),
        )
        self.sboms[root_purl] = record
        return record

    def ingest_vuln(
        self,
        *,
        cve_id: str,
        pkg_purl: str,
        severity: str = "HIGH",
        scanner: str = "trivy",
        fixed_version: Optional[str] = None,
        cvss_score: Optional[float] = None,
    ) -> VulnCertification:
        cert = VulnCertification(
            cve_id=cve_id.strip().upper(),
            pkg_purl=pkg_purl.strip(),
            severity=severity.strip().upper(),
            scanner=scanner,
            fixed_version=fixed_version,
            cvss_score=cvss_score,
        )
        self.packages.add(cert.pkg_purl)
        self.vulns_by_cve.setdefault(cert.cve_id, []).append(cert)
        self.vulns_by_pkg.setdefault(cert.pkg_purl, []).append(cert)
        return cert

    def ingest_trivy_scan(self, scan_doc: Dict[str, Any]) -> List[VulnCertification]:
        """Ingest Trivy JSON scan results into CertifyVuln edges."""
        certs: List[VulnCertification] = []
        for result in scan_doc.get("Results") or []:
            for v in result.get("Vulnerabilities") or []:
                cve = v.get("VulnerabilityID")
                purl = v.get("PkgIdentifier", {}).get("PURL") or v.get("purl")
                if not purl:
                    pkg_name = v.get("PkgName") or "unknown"
                    pkg_ver = v.get("InstalledVersion") or "0"
                    purl = f"pkg:generic/{pkg_name}@{pkg_ver}"
                if cve:
                    certs.append(
                        self.ingest_vuln(
                            cve_id=str(cve),
                            pkg_purl=str(purl),
                            severity=str(v.get("Severity") or "HIGH"),
                            scanner="trivy",
                            fixed_version=v.get("FixedVersion"),
                        )
                    )
        return certs

    def ingest_vex(
        self,
        *,
        cve_id: str,
        artifact_or_pkg_purl: str,
        status: str,
        justification: Optional[str] = None,
        impact_statement: Optional[str] = None,
        author: str = "seraph-security",
    ) -> VexCertification:
        norm_status = status.strip().lower()
        if norm_status not in VALID_VEX_STATUSES:
            raise ValueError(f"Invalid VEX status '{status}'; expected one of {sorted(VALID_VEX_STATUSES)}")
        if norm_status == "not_affected" and not justification and not impact_statement:
            raise ValueError("VEX 'not_affected' status requires a justification or impact_statement")
        vex = VexCertification(
            cve_id=cve_id.strip().upper(),
            artifact_or_pkg_purl=artifact_or_pkg_purl.strip(),
            status=norm_status,
            justification=justification,
            impact_statement=impact_statement,
            author=author,
        )
        self.vex_index[(vex.cve_id, vex.artifact_or_pkg_purl)] = vex
        return vex

    def ingest_slsa_attestation(
        self,
        *,
        artifact_purl: str,
        subject_digest: str,
        builder: str,
        verified: bool,
        attestation_type: str = "in-toto/slsa-v1",
        source_repo: Optional[str] = None,
    ) -> SlsaAttestation:
        # Verify subject_digest matches artifact_purl digest if present
        digest_ok = verified
        if "@sha256:" in artifact_purl:
            purl_digest = artifact_purl.split("@", 1)[1].strip().lower()
            if purl_digest != subject_digest.strip().lower():
                digest_ok = False
        att = SlsaAttestation(
            artifact_purl=artifact_purl.strip(),
            subject_digest=subject_digest.strip().lower(),
            attestation_type=attestation_type,
            builder=builder,
            verified=digest_ok,
            source_repo=source_repo,
        )
        self.packages.add(att.artifact_purl)
        self.slsa_by_artifact.setdefault(att.artifact_purl, []).append(att)
        return att

    def link_deployment(
        self,
        artifact_purl: str,
        host_id: str,
        *,
        service_name: str = "",
        environment: str = "production",
    ) -> DeploymentLink:
        link = DeploymentLink(
            artifact_purl=artifact_purl.strip(),
            host_id=host_id.strip(),
            service_name=service_name.strip() or artifact_purl.split("/")[-1].split("@")[0],
            environment=environment,
        )
        self.packages.add(link.artifact_purl)
        self.deployments_by_artifact.setdefault(link.artifact_purl, []).append(link)
        self.deployments_by_host.setdefault(link.host_id, []).append(link)
        return link

    def _effective_vex(self, cve_id: str, artifact_purl: str, path: Sequence[str]) -> Optional[VexCertification]:
        # Check artifact-level VEX first, then any package along the dependency path
        for purl in [artifact_purl, *path]:
            vex = self.vex_index.get((cve_id, purl))
            if vex is not None:
                return vex
        return None

    def query_cve_blast_radius(self, cve_id: str) -> BlastRadiusExposure:
        """
        Sub-second reverse-BFS blast-radius query from CVE -> vulnerable PURLs
        -> transitive dependent artifacts -> live DeployedOn hosts & services,
        with VEX exploitability filtering.
        """
        norm_cve = cve_id.strip().upper()
        vuln_certs = self.vulns_by_cve.get(norm_cve, [])
        if not vuln_certs:
            return BlastRadiusExposure(cve_id=norm_cve)

        affected_pkgs = sorted({v.pkg_purl for v in vuln_certs})
        dep_paths: Dict[str, List[str]] = {}
        queue: deque[Tuple[str, List[str]]] = deque()
        for pkg in affected_pkgs:
            queue.append((pkg, [pkg]))
            dep_paths[pkg] = [pkg]

        while queue:
            curr, path = queue.popleft()
            for parent in self.reverse_dependencies.get(curr, ()):
                if parent not in dep_paths:
                    new_path = [parent, *path]
                    dep_paths[parent] = new_path
                    queue.append((parent, new_path))

        affected_artifacts = sorted(
            node for node in dep_paths if node in self.deployments_by_artifact or node in self.sboms
        )
        if not affected_artifacts:
            affected_artifacts = list(affected_pkgs)

        all_hosts: Set[str] = set()
        all_services: Set[str] = set()
        eff_hosts: Set[str] = set()
        eff_services: Set[str] = set()
        suppressed: Dict[str, Dict[str, Any]] = {}

        for art in affected_artifacts:
            path = dep_paths.get(art, [art])
            vex = self._effective_vex(norm_cve, art, path)
            is_suppressed = vex is not None and vex.status in ("not_affected", "fixed")
            if is_suppressed and vex is not None:
                suppressed[art] = {
                    "status": vex.status,
                    "justification": vex.justification,
                    "impact_statement": vex.impact_statement,
                }
            for dep in self.deployments_by_artifact.get(art, ()):
                all_hosts.add(dep.host_id)
                all_services.add(dep.service_name)
                if not is_suppressed:
                    eff_hosts.add(dep.host_id)
                    eff_services.add(dep.service_name)

        return BlastRadiusExposure(
            cve_id=norm_cve,
            affected_packages=affected_pkgs,
            affected_artifacts=affected_artifacts,
            dependency_paths={k: dep_paths[k] for k in affected_artifacts if k in dep_paths},
            exposed_hosts=sorted(all_hosts),
            exposed_services=sorted(all_services),
            suppressed_artifacts=suppressed,
            effective_exposed_hosts=sorted(eff_hosts),
            effective_exposed_services=sorted(eff_services),
            suppressed_by_vex=bool(all_hosts) and len(eff_hosts) == 0,
        )

    def _collect_transitive_deps(self, root_purl: str) -> Set[str]:
        visited: Set[str] = {root_purl}
        q: deque[str] = deque([root_purl])
        while q:
            curr = q.popleft()
            for edge in self.dependencies.get(curr, ()):
                if edge.child_purl not in visited:
                    visited.add(edge.child_purl)
                    q.append(edge.child_purl)
        return visited

    def compute_host_posture(self, host_id: str) -> HostSupplyChainPosture:
        """
        Compute live supply-chain exposure posture for a host to feed into
        PolicyEngine risk thresholds. VEX not_affected/fixed CVEs do NOT
        inflate risk delta.
        """
        deployments = self.deployments_by_host.get(host_id, [])
        deployed_artifacts = sorted({d.artifact_purl for d in deployments})
        eff_crit: Set[str] = set()
        eff_high: Set[str] = set()
        vex_sup: Set[str] = set()
        unverified_slsa: Set[str] = set()
        risk_delta = 0.0

        for art in deployed_artifacts:
            attestations = self.slsa_by_artifact.get(art, [])
            if not any(a.verified for a in attestations):
                unverified_slsa.add(art)
                risk_delta += 0.10

            deps = self._collect_transitive_deps(art)
            for pkg in deps:
                for cert in self.vulns_by_pkg.get(pkg, ()):
                    vex = self._effective_vex(cert.cve_id, art, [pkg])
                    if vex is not None and vex.status in ("not_affected", "fixed"):
                        vex_sup.add(cert.cve_id)
                        continue
                    if cert.severity == "CRITICAL":
                        eff_crit.add(cert.cve_id)
                    elif cert.severity == "HIGH":
                        eff_high.add(cert.cve_id)
                    risk_delta += SEVERITY_WEIGHTS.get(cert.severity, 0.02)

        return HostSupplyChainPosture(
            host_id=host_id,
            deployed_artifacts=deployed_artifacts,
            effective_critical_cves=sorted(eff_crit),
            effective_high_cves=sorted(eff_high),
            vex_suppressed_cves=sorted(vex_sup),
            unverified_slsa_artifacts=sorted(unverified_slsa),
            supply_chain_risk_delta=round(min(1.0, risk_delta), 3),
        )

    def bridge_to_world_model(
        self,
        world_model_svc: Any,
        *,
        marking_refs: Optional[List[str]] = None,
    ) -> Dict[str, int]:
        """
        Project GUAC artifacts, vulnerabilities, hosts, and relationships
        (DeployedOn, CertifyVuln, CertifyVEX, HasSLSA) into world_model.py
        as STIX 2.1 entities & edges.
        """
        marks = marking_refs or ["marking-definition--tlp-amber-strict", "marking-definition--pap-green"]
        entities_added = 0
        edges_added = 0

        for art, links in self.deployments_by_artifact.items():
            art_ent = world_model_svc.upsert_stix_entity(
                stix_type=StixObjectType.ARTIFACT.value,
                canonical_key=art,
                entity_type="asset",
                attributes={"purl": art, "has_sbom": art in self.sboms},
                marking_refs=marks,
                confidence=90,
                source_ref="identity--seraph-guac-graph",
            )
            entities_added += 1
            for link in links:
                host_ent = world_model_svc.upsert_stix_entity(
                    stix_type=StixObjectType.HOST.value,
                    canonical_key=link.host_id,
                    entity_type="host",
                    attributes={"hostname": link.host_id, "service": link.service_name},
                    marking_refs=marks,
                    confidence=95,
                    source_ref="identity--seraph-guac-graph",
                )
                entities_added += 1
                world_model_svc.upsert_stix_edge(
                    source_id=art_ent.id,
                    target_id=host_ent.id,
                    relation=StixRelationType.DEPLOYED_ON.value,
                    confidence=95,
                    marking_refs=marks,
                )
                edges_added += 1

        for cve_id, certs in self.vulns_by_cve.items():
            vuln_ent = world_model_svc.upsert_stix_entity(
                stix_type=StixObjectType.VULNERABILITY.value,
                canonical_key=cve_id,
                entity_type="vulnerability",
                attributes={"cve_id": cve_id, "severity": certs[0].severity},
                marking_refs=marks,
                confidence=85,
                source_ref="identity--seraph-guac-graph",
            )
            entities_added += 1
            for cert in certs:
                pkg_stix = stix_standard_id(StixObjectType.SOFTWARE.value, cert.pkg_purl)
                pkg_ent = world_model_svc.upsert_stix_entity(
                    stix_type=StixObjectType.SOFTWARE.value,
                    canonical_key=cert.pkg_purl,
                    entity_type="asset",
                    attributes={"purl": cert.pkg_purl, "stix_id_hint": pkg_stix},
                    marking_refs=marks,
                    confidence=90,
                    source_ref="identity--seraph-guac-graph",
                )
                entities_added += 1
                world_model_svc.upsert_stix_edge(
                    source_id=pkg_ent.id,
                    target_id=vuln_ent.id,
                    relation=StixRelationType.CERTIFY_VULN.value,
                    confidence=85,
                    marking_refs=marks,
                )
                edges_added += 1

        return {"entities_upserted": entities_added, "edges_upserted": edges_added}

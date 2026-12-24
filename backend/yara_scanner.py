"""Automated YARA Drop/Watch Directory Scanner for SERAPH.

Periodically scans configured watch/drop/quarantine directories against
backend/yara_rules/*.yar, deduplicates matches by (file_sha256, rule_name),
and emits real alerts into the unified telemetry pipeline / MongoDB alerts.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

# Built-in fallback signatures used only if neither yara-python nor yara CLI is installed
_FALLBACK_SIGNATURES: List[Tuple[str, str, str, bytes]] = [
    ("EICAR_Standard_Antivirus_Test_File", "high", "T1204", b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"),
    ("Linux_Reverse_Shell_Bash_Interactive", "critical", "T1059.004", b"/dev/tcp/"),
    ("Linux_Reverse_Shell_Python_Socket", "critical", "T1059.006", b"pty.spawn"),
    ("Linux_Webshell_PHP_Eval_Exec", "high", "T1505.003", b"eval($_POST"),
]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class AutomatedYaraScanner:
    """Background watcher and on-demand directory scanner for YARA rules."""

    def __init__(
        self,
        rules_dir: Optional[str] = None,
        watch_dirs: Optional[List[str]] = None,
        poll_interval_seconds: float = 30.0,
        max_file_size_bytes: int = 25 * 1024 * 1024,
    ) -> None:
        default_rules = Path(__file__).resolve().parent / "yara_rules"
        self.rules_dir = Path(rules_dir) if rules_dir else default_rules
        env_dirs = [d.strip() for d in os.environ.get("SERAPH_YARA_WATCH_DIRS", "").split(",") if d.strip()]
        if watch_dirs is not None:
            resolved_dirs = [Path(d) for d in watch_dirs]
        elif env_dirs:
            resolved_dirs = [Path(d) for d in env_dirs]
        else:
            default_shared = [
                Path("/var/lib/seraph-agent-state/quarantine"),
                Path("/var/lib/seraph-agent-state/triage"),
                Path("/var/lib/anti-ai-defense/quarantine"),
            ]
            resolved_dirs = [d for d in default_shared if d.exists()]
        self.watch_dirs: List[Path] = resolved_dirs
        self.poll_interval_seconds = poll_interval_seconds
        self.max_file_size_bytes = max_file_size_bytes
        self._seen_matches: Set[Tuple[str, str]] = set()
        self._running = False
        self._task: Optional[asyncio.Task] = None
        self.stats: Dict[str, int] = {
            "scans_completed": 0,
            "files_scanned": 0,
            "matches_found": 0,
            "alerts_emitted": 0,
        }

    def rule_files(self) -> List[Path]:
        if not self.rules_dir.exists():
            return []
        return sorted(list(self.rules_dir.glob("*.yar")) + list(self.rules_dir.glob("*.yara")))

    def _scan_file_with_yara_cli(self, target: Path, rule_file: Path) -> List[str]:
        yara_bin = shutil.which("yara")
        if not yara_bin:
            return []
        try:
            proc = subprocess.run(
                [yara_bin, str(rule_file), str(target)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []
            rules = []
            for line in proc.stdout.strip().splitlines():
                parts = line.strip().split()
                if parts:
                    rules.append(parts[0])
            return rules
        except Exception:
            return []

    def _scan_file_fallback(self, target: Path) -> List[Tuple[str, str, str]]:
        try:
            data = target.read_bytes()
        except OSError:
            return []
        hits: List[Tuple[str, str, str]] = []
        for rule_name, severity, mitre, needle in _FALLBACK_SIGNATURES:
            if needle in data:
                # Extra check for bash reverse shell so benign docs with /dev/tcp/ alone don't false-positive
                if rule_name == "Linux_Reverse_Shell_Bash_Interactive" and b"bash -i" not in data and b"/bin/sh -i" not in data:
                    continue
                hits.append((rule_name, severity, mitre))
        return hits

    def scan_file(self, target: Path) -> List[Dict[str, Any]]:
        if not target.exists() or not target.is_file():
            return []
        try:
            size = target.stat().st_size
        except OSError:
            return []
        if size == 0 or size > self.max_file_size_bytes:
            return []

        self.stats["files_scanned"] += 1
        sha = _sha256_file(target)
        matched_rules: List[Tuple[str, str, str]] = []

        yara_bin = shutil.which("yara")
        rfiles = self.rule_files()
        if yara_bin and rfiles:
            for rf in rfiles:
                for rname in self._scan_file_with_yara_cli(target, rf):
                    matched_rules.append((rname, "high", "T1204"))
        if not matched_rules:
            matched_rules.extend(self._scan_file_fallback(target))

        results: List[Dict[str, Any]] = []
        for rname, sev, mitre in matched_rules:
            dedup_key = (sha, rname)
            if dedup_key in self._seen_matches:
                continue
            self._seen_matches.add(dedup_key)
            self.stats["matches_found"] += 1
            results.append(
                {
                    "rule_name": rname,
                    "severity": sev,
                    "mitre_technique": mitre,
                    "file_path": str(target),
                    "file_sha256": sha,
                    "file_size": size,
                    "detected_at": datetime.now(timezone.utc).isoformat(),
                }
            )
        return results

    async def scan_directories(self, dirs: Optional[List[Path]] = None, db=None) -> List[Dict[str, Any]]:
        scan_dirs = dirs if dirs is not None else self.watch_dirs
        all_matches: List[Dict[str, Any]] = []
        for d in scan_dirs:
            if not d.exists() or not d.is_dir():
                continue
            for item in sorted(d.rglob("*")):
                if item.is_file():
                    hits = await asyncio.to_thread(self.scan_file, item)
                    for hit in hits:
                        all_matches.append(hit)
                        await self._emit_match_alert(hit, db=db)
        self.stats["scans_completed"] += 1
        return all_matches

    async def _emit_match_alert(self, hit: Dict[str, Any], db=None) -> None:
        try:
            try:
                from telemetry_pipeline import telemetry_pipeline
            except ImportError:
                from backend.telemetry_pipeline import telemetry_pipeline

            if db is not None and telemetry_pipeline._db is None:
                telemetry_pipeline.set_database(db)

            await telemetry_pipeline.ingest_normalized_alert(
                {
                    "source": "yara_automated",
                    "title": f"YARA Match: {hit['rule_name']} in {Path(hit['file_path']).name}",
                    "rule_name": hit["rule_name"],
                    "message": f"Automated YARA scanner matched {hit['rule_name']} on {hit['file_path']} (sha256={hit['file_sha256'][:16]}...)",
                    "severity": hit.get("severity", "high"),
                    "host_id": "lenovo-host",
                    "file_path": hit["file_path"],
                    "mitre_technique": hit.get("mitre_technique", "T1204"),
                    "mitre_tactic": "Execution",
                    "timestamp": hit["detected_at"],
                },
                evaluate_sigma=False,
                correlate=True,
            )
            self.stats["alerts_emitted"] += 1
        except Exception as exc:
            logger.warning("Failed to emit YARA match alert: %s", exc)

    async def _loop(self) -> None:
        while self._running:
            try:
                await self.scan_directories()
            except Exception as exc:
                logger.warning("AutomatedYaraScanner loop error: %s", exc)
            await asyncio.sleep(self.poll_interval_seconds)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        try:
            self._task = asyncio.get_running_loop().create_task(self._loop())
        except RuntimeError:
            self._running = False

    async def stop(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    def get_status(self) -> Dict[str, Any]:
        return {
            "running": self._running,
            "rules_dir": str(self.rules_dir),
            "rule_files_count": len(self.rule_files()),
            "watch_dirs": [str(d) for d in self.watch_dirs],
            "stats": dict(self.stats),
        }


automated_yara_scanner = AutomatedYaraScanner()

"""Real Host Visibility & Active Containment for SERAPH Unified Agent.

Provides:
- Host /proc visibility (SERAPH_HOST_PROC=/host/proc fallback /proc)
- Safe iptables host isolation / unisolation preserving loopback, Tailscale,
  ESTABLISHED/RELATED SSH sessions, and the configured SERAPH backend
- Process-tree termination with hard safety denylist (PID 1, systemd, sshd,
  tailscaled, dockerd, containerd, arda*, edgek-beast)
- Forensic triage bundle capture (.tar.gz + SHA-256 manifest)
- Real file quarantine & restore with SHA-256 manifest and protected-path guard
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import platform
import shutil
import signal
import socket
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

PROTECTED_PIDS: Set[int] = {0, 1}
PROTECTED_PROCESS_EXACT: Set[str] = {
    "systemd",
    "init",
    "sshd",
    "tailscaled",
    "dockerd",
    "containerd",
    "containerd-shim",
    "containerd-shim-runc-v2",
    "kubelet",
    "seraph-unified-agent",
    "dbus-daemon",
    "journald",
    "systemd-journald",
    "systemd-udevd",
}
PROTECTED_PROCESS_SUBSTRINGS: Tuple[str, ...] = (
    "arda",
    "edgek-beast",
    "edgek_beast",
    "tailscaled",
)

PROTECTED_PATH_PREFIXES: Tuple[str, ...] = (
    "/etc/arda",
    "/var/lib/arda",
    "/usr/lib/arda",
    "/usr/local/libexec/arda",
    "/sys/fs/bpf",
    "/boot",
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/proc",
    "/sys",
    "/dev",
)

ISOLATION_CHAIN = "SERAPH_ISOLATE"


def resolve_host_proc(proc_root: Optional[str] = None) -> Path:
    """Resolve host /proc mount path (SERAPH_HOST_PROC -> /host/proc -> /proc)."""
    if proc_root:
        p = Path(proc_root)
        if p.exists():
            return p
    env_proc = os.environ.get("SERAPH_HOST_PROC", "").strip()
    if env_proc and Path(env_proc).exists():
        return Path(env_proc)
    if Path("/host/proc").exists():
        return Path("/host/proc")
    return Path("/proc")


def configure_psutil_host_proc(proc_root: Optional[str] = None) -> str:
    """Point psutil at the resolved host /proc mount when available."""
    resolved = str(resolve_host_proc(proc_root))
    try:
        import psutil  # type: ignore

        if hasattr(psutil, "PROCFS_PATH") and os.path.isdir(resolved):
            psutil.PROCFS_PATH = resolved
    except Exception:
        pass
    return resolved


def collect_host_processes(proc_root: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    """Collect real host processes directly from proc_root (works in container with /host/proc)."""
    root = resolve_host_proc(proc_root)
    processes: List[Dict[str, Any]] = []
    if not root.exists():
        return processes

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        name = ""
        ppid = 0
        uid = ""
        try:
            status_path = entry / "status"
            if status_path.exists():
                for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("Name:"):
                        name = line.split(":", 1)[1].strip()
                    elif line.startswith("PPid:"):
                        try:
                            ppid = int(line.split(":", 1)[1].strip())
                        except ValueError:
                            ppid = 0
                    elif line.startswith("Uid:"):
                        parts = line.split(":", 1)[1].strip().split()
                        if parts:
                            uid = parts[0]
        except Exception:
            continue

        cmdline = ""
        try:
            cmd_path = entry / "cmdline"
            if cmd_path.exists():
                raw_cmd = cmd_path.read_bytes()
                cmdline = " ".join(p for p in raw_cmd.decode("utf-8", errors="ignore").split("\x00") if p)
        except Exception:
            pass

        exe = ""
        try:
            exe_path = entry / "exe"
            if exe_path.is_symlink():
                exe = os.readlink(exe_path)
        except Exception:
            pass

        if not name and cmdline:
            name = Path(cmdline.split()[0]).name

        processes.append(
            {
                "pid": pid,
                "ppid": ppid,
                "name": name or f"pid-{pid}",
                "cmdline": cmdline,
                "user": uid,
                "exe": exe,
            }
        )
        if len(processes) >= limit:
            break
    return processes


def is_protected_process(pid: int, name: str = "", cmdline: str = "") -> Tuple[bool, str]:
    """Check if a PID/process is protected by the hard safety denylist."""
    if pid in PROTECTED_PIDS or pid <= 1:
        return True, f"protected_pid:{pid}"
    if pid == os.getpid():
        return True, "protected_self_pid"
    lname = (name or "").strip().lower()
    lcmd = (cmdline or "").strip().lower()
    if lname in PROTECTED_PROCESS_EXACT:
        return True, f"protected_process_name:{lname}"
    for sub in PROTECTED_PROCESS_SUBSTRINGS:
        if sub in lname or sub in lcmd:
            return True, f"protected_process_pattern:{sub}"
    return False, ""


def get_descendant_pids(root_pid: int, proc_root: Optional[str] = None) -> List[Dict[str, Any]]:
    """Return target process and all descendant processes from proc_root."""
    procs = collect_host_processes(proc_root=proc_root, limit=5000)
    by_pid = {p["pid"]: p for p in procs}
    children_map: Dict[int, List[int]] = {}
    for p in procs:
        children_map.setdefault(p["ppid"], []).append(p["pid"])

    result: List[Dict[str, Any]] = []
    queue = [root_pid]
    visited: Set[int] = set()
    while queue:
        cur = queue.pop(0)
        if cur in visited:
            continue
        visited.add(cur)
        if cur in by_pid:
            result.append(by_pid[cur])
        for child in children_map.get(cur, []):
            if child not in visited:
                queue.append(child)
    return result


def kill_process_tree(
    pid: int,
    *,
    proc_root: Optional[str] = None,
    grace_seconds: float = 2.0,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Terminate a process and all its children safely (SIGTERM -> SIGKILL) with safety denylist."""
    try:
        target_pid = int(pid)
    except (TypeError, ValueError):
        return {"killed": False, "error": f"Invalid PID: {pid}"}

    if target_pid in PROTECTED_PIDS or target_pid <= 1:
        return {"killed": False, "blocked_by_safety": True, "reason": f"protected_pid:{target_pid}", "pid": target_pid}

    tree = get_descendant_pids(target_pid, proc_root=proc_root)
    if not tree:
        # Target might still exist as a process even if proc_root was minimal
        protected, reason = is_protected_process(target_pid)
        if protected:
            return {"killed": False, "blocked_by_safety": True, "reason": reason, "pid": target_pid}
        tree = [{"pid": target_pid, "ppid": 0, "name": "", "cmdline": ""}]

    # Safety check EVERY process in the tree before sending any signal
    for proc in tree:
        protected, reason = is_protected_process(proc["pid"], proc.get("name", ""), proc.get("cmdline", ""))
        if protected:
            return {
                "killed": False,
                "blocked_by_safety": True,
                "reason": reason,
                "protected_pid": proc["pid"],
                "protected_name": proc.get("name", ""),
                "pid": target_pid,
            }

    pids_to_kill = [p["pid"] for p in reversed(tree)]  # children first
    if dry_run:
        return {
            "killed": True,
            "dry_run": True,
            "pid": target_pid,
            "target_pids": pids_to_kill,
        }

    signaled_term: List[int] = []
    errors: List[str] = []
    for p in pids_to_kill:
        try:
            os.kill(p, signal.SIGTERM)
            signaled_term.append(p)
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            errors.append(f"pid {p}: {exc}")

    # Wait up to grace_seconds for clean exit
    deadline = time.monotonic() + max(0.0, grace_seconds)
    alive = set(signaled_term)
    while alive and time.monotonic() < deadline:
        for p in list(alive):
            try:
                os.kill(p, 0)
            except ProcessLookupError:
                alive.discard(p)
            except PermissionError:
                alive.discard(p)
        if alive:
            time.sleep(0.05)

    signaled_kill: List[int] = []
    for p in list(alive):
        try:
            os.kill(p, signal.SIGKILL)
            signaled_kill.append(p)
        except ProcessLookupError:
            pass
        except PermissionError as exc:
            errors.append(f"pid {p} SIGKILL: {exc}")

    return {
        "killed": len(errors) == 0 and (len(signaled_term) > 0 or len(signaled_kill) > 0),
        "pid": target_pid,
        "target_pids": pids_to_kill,
        "signaled_sigterm": signaled_term,
        "signaled_sigkill": signaled_kill,
        "errors": errors,
    }


def _extract_backend_host_port(backend_url: Optional[str]) -> Tuple[Optional[str], Optional[int]]:
    url = (backend_url or os.environ.get("SERAPH_BACKEND_URL") or "http://127.0.0.1:8001").strip()
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if host and host not in {"localhost", "127.0.0.1"}:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                try:
                    host = socket.gethostbyname(host)
                except OSError:
                    pass
        return host, port
    except Exception:
        return "127.0.0.1", 8001


def build_isolation_rules(
    *,
    backend_url: Optional[str] = None,
    ssh_port: int = 22,
    extra_allow_cidrs: Optional[List[str]] = None,
) -> List[List[str]]:
    """Build safe iptables isolation rules preserving loopback, Tailscale, SSH, and SERAPH backend."""
    backend_host, backend_port = _extract_backend_host_port(backend_url)
    rules: List[List[str]] = [
        # Ensure clean dedicated chain
        ["iptables", "-N", ISOLATION_CHAIN],
        ["iptables", "-F", ISOLATION_CHAIN],
        # 1. Strictly preserve loopback
        ["iptables", "-A", ISOLATION_CHAIN, "-i", "lo", "-j", "RETURN"],
        ["iptables", "-A", ISOLATION_CHAIN, "-o", "lo", "-j", "RETURN"],
        ["iptables", "-A", ISOLATION_CHAIN, "-s", "127.0.0.0/8", "-j", "RETURN"],
        ["iptables", "-A", ISOLATION_CHAIN, "-d", "127.0.0.0/8", "-j", "RETURN"],
        # 2. Strictly preserve Tailscale CGNAT mesh (100.64.0.0/10)
        ["iptables", "-A", ISOLATION_CHAIN, "-s", "100.64.0.0/10", "-j", "RETURN"],
        ["iptables", "-A", ISOLATION_CHAIN, "-d", "100.64.0.0/10", "-j", "RETURN"],
        # 3. Strictly preserve established SSH / management sessions
        ["iptables", "-A", ISOLATION_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"],
        ["iptables", "-A", ISOLATION_CHAIN, "-p", "tcp", "--dport", str(ssh_port), "-j", "RETURN"],
        ["iptables", "-A", ISOLATION_CHAIN, "-p", "tcp", "--sport", str(ssh_port), "-j", "RETURN"],
    ]

    # 4. Preserve SERAPH backend endpoint if non-loopback
    if backend_host and backend_host not in {"127.0.0.1", "localhost"}:
        try:
            ipaddress.ip_address(backend_host)
            if backend_port:
                rules.append(["iptables", "-A", ISOLATION_CHAIN, "-p", "tcp", "-d", backend_host, "--dport", str(backend_port), "-j", "RETURN"])
                rules.append(["iptables", "-A", ISOLATION_CHAIN, "-p", "tcp", "-s", backend_host, "--sport", str(backend_port), "-j", "RETURN"])
            else:
                rules.append(["iptables", "-A", ISOLATION_CHAIN, "-d", backend_host, "-j", "RETURN"])
                rules.append(["iptables", "-A", ISOLATION_CHAIN, "-s", backend_host, "-j", "RETURN"])
        except ValueError:
            pass

    for cidr in extra_allow_cidrs or []:
        try:
            net = str(ipaddress.ip_network(cidr, strict=False))
            rules.append(["iptables", "-A", ISOLATION_CHAIN, "-s", net, "-j", "RETURN"])
            rules.append(["iptables", "-A", ISOLATION_CHAIN, "-d", net, "-j", "RETURN"])
        except ValueError:
            continue

    # 5. Drop all other traffic on the isolation chain
    rules.append(["iptables", "-A", ISOLATION_CHAIN, "-j", "DROP"])
    return rules


def validate_isolation_safety(rules: List[List[str]]) -> Tuple[bool, List[str]]:
    """Verify mandatory anti-lockout allowlists exist before any DROP rule."""
    joined = [" ".join(r) for r in rules]
    missing: List[str] = []
    if not any("127.0.0.0/8" in r and "RETURN" in r for r in joined):
        missing.append("loopback_127.0.0.0/8")
    if not any("100.64.0.0/10" in r and "RETURN" in r for r in joined):
        missing.append("tailscale_100.64.0.0/10")
    if not any("ESTABLISHED,RELATED" in r and "RETURN" in r for r in joined):
        missing.append("established_related_sessions")
    return len(missing) == 0, missing


def isolate_host(
    *,
    backend_url: Optional[str] = None,
    ssh_port: int = 22,
    extra_allow_cidrs: Optional[List[str]] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Apply safe iptables host isolation preserving loopback, Tailscale, SSH, and SERAPH backend."""
    rules = build_isolation_rules(
        backend_url=backend_url,
        ssh_port=ssh_port,
        extra_allow_cidrs=extra_allow_cidrs,
    )
    safe, missing = validate_isolation_safety(rules)
    if not safe:
        return {
            "isolated": False,
            "blocked_by_safety": True,
            "missing_allowlists": missing,
            "error": f"Refusing isolation without mandatory allowlists: {missing}",
        }

    if dry_run:
        return {
            "isolated": True,
            "dry_run": True,
            "chain": ISOLATION_CHAIN,
            "rules": [" ".join(r) for r in rules],
            "preserved": ["127.0.0.0/8", "100.64.0.0/10", "ESTABLISHED,RELATED", f"ssh:{ssh_port}", backend_url or "127.0.0.1:8001"],
        }

    if not shutil.which("iptables"):
        return {"isolated": False, "error": "iptables binary not available"}

    applied: List[str] = []
    for cmd in rules:
        # -N may return exit 1 if chain already exists; ignore only that
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if proc.returncode != 0 and not (len(cmd) >= 2 and cmd[1] == "-N" and "Chain already exists" in proc.stderr):
            return {"isolated": False, "error": proc.stderr.strip() or f"Failed: {' '.join(cmd)}", "applied": applied}
        applied.append(" ".join(cmd))

    # Jump INPUT and OUTPUT to SERAPH_ISOLATE if not already linked
    for parent in ("INPUT", "OUTPUT"):
        chk = subprocess.run(["iptables", "-C", parent, "-j", ISOLATION_CHAIN], capture_output=True, text=True, timeout=10)
        if chk.returncode != 0:
            ins = subprocess.run(["iptables", "-I", parent, "1", "-j", ISOLATION_CHAIN], capture_output=True, text=True, timeout=10)
            if ins.returncode != 0:
                return {"isolated": False, "error": ins.stderr.strip(), "applied": applied}
            applied.append(f"iptables -I {parent} 1 -j {ISOLATION_CHAIN}")

    return {
        "isolated": True,
        "chain": ISOLATION_CHAIN,
        "applied_rules": len(applied),
        "preserved": ["127.0.0.0/8", "100.64.0.0/10", "ESTABLISHED,RELATED", f"ssh:{ssh_port}"],
    }


def unisolate_host(*, dry_run: bool = False) -> Dict[str, Any]:
    """Remove SERAPH_ISOLATE iptables isolation rules cleanly."""
    cmds = [
        ["iptables", "-D", "INPUT", "-j", ISOLATION_CHAIN],
        ["iptables", "-D", "OUTPUT", "-j", ISOLATION_CHAIN],
        ["iptables", "-F", ISOLATION_CHAIN],
        ["iptables", "-X", ISOLATION_CHAIN],
    ]
    if dry_run:
        return {"unisolated": True, "dry_run": True, "commands": [" ".join(c) for c in cmds]}
    if not shutil.which("iptables"):
        return {"unisolated": False, "error": "iptables binary not available"}

    for cmd in cmds:
        subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    return {"unisolated": True, "chain": ISOLATION_CHAIN}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_protected_path(path: Path) -> bool:
    resolved = str(path.resolve())
    for prefix in PROTECTED_PATH_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            return True
    return False


def _resolve_quarantine_dir(quarantine_dir: Optional[str] = None) -> Path:
    if quarantine_dir:
        qdir = Path(quarantine_dir)
    else:
        env_q = os.environ.get("SERAPH_QUARANTINE_DIR", "").strip()
        qdir = Path(env_q) if env_q else Path(tempfile.gettempdir()) / "seraph-quarantine"
    qdir.mkdir(parents=True, exist_ok=True)
    return qdir


def quarantine_file_safe(
    filepath: str,
    *,
    quarantine_dir: Optional[str] = None,
    reason: str = "threat_containment",
) -> Dict[str, Any]:
    """Move a file into quarantine with restricted permissions and SHA-256 + original-path manifest."""
    src = Path(filepath)
    if not src.exists() or not src.is_file():
        return {"quarantined": False, "error": f"File not found: {filepath}"}
    if _is_protected_path(src):
        return {
            "quarantined": False,
            "blocked_by_safety": True,
            "error": f"Refusing to quarantine protected system/ARDA path: {src.resolve()}",
        }

    qdir = _resolve_quarantine_dir(quarantine_dir)
    qid = f"q_{uuid.uuid4().hex[:12]}"
    sha256 = _sha256_file(src)
    st = src.stat()
    orig_mode = st.st_mode & 0o7777
    dest = qdir / f"{qid}.quar"
    meta_path = qdir / f"{qid}.meta.json"

    shutil.move(str(src), str(dest))
    try:
        os.chmod(dest, 0o000)
    except OSError:
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass

    manifest = {
        "quarantine_id": qid,
        "original_path": str(src.resolve()),
        "quarantine_path": str(dest),
        "sha256": sha256,
        "original_mode": orig_mode,
        "size_bytes": st.st_size,
        "reason": reason,
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
    }
    meta_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    try:
        os.chmod(meta_path, 0o600)
    except OSError:
        pass

    return {"quarantined": True, **manifest}


def restore_quarantine_file_safe(
    quarantine_id: str,
    *,
    quarantine_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Restore a quarantined file using its JSON manifest and verify SHA-256 integrity."""
    qdir = _resolve_quarantine_dir(quarantine_dir)
    meta_path = qdir / f"{quarantine_id}.meta.json"
    quar_path = qdir / f"{quarantine_id}.quar"
    if not meta_path.exists() or not quar_path.exists():
        return {"restored": False, "error": f"Quarantine item not found: {quarantine_id}"}

    manifest = json.loads(meta_path.read_text(encoding="utf-8"))
    orig_path = Path(manifest["original_path"])
    if _is_protected_path(orig_path):
        return {"restored": False, "blocked_by_safety": True, "error": f"Refusing restore into protected path: {orig_path}"}

    # Make readable to verify hash and move back
    os.chmod(quar_path, 0o600)
    actual_sha = _sha256_file(quar_path)
    expected_sha = manifest.get("sha256")
    if expected_sha and actual_sha != expected_sha:
        return {
            "restored": False,
            "error": "SHA-256 integrity mismatch during restore",
            "expected_sha256": expected_sha,
            "actual_sha256": actual_sha,
        }

    orig_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(quar_path), str(orig_path))
    try:
        os.chmod(orig_path, int(manifest.get("original_mode", 0o644)))
    except OSError:
        pass
    try:
        meta_path.unlink(missing_ok=True)
    except OSError:
        pass

    return {
        "restored": True,
        "quarantine_id": quarantine_id,
        "restored_path": str(orig_path),
        "sha256": actual_sha,
        "restored_at": datetime.now(timezone.utc).isoformat(),
    }


def capture_triage_bundle(
    *,
    triage_dir: Optional[str] = None,
    proc_root: Optional[str] = None,
    extra_files: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Capture live process tree, open sockets, system metadata, and file hashes into a .tar.gz bundle."""
    if triage_dir:
        out_dir = Path(triage_dir)
    else:
        env_t = os.environ.get("SERAPH_TRIAGE_DIR", "").strip()
        out_dir = Path(env_t) if env_t else Path(tempfile.gettempdir()) / "seraph-triage"
    out_dir.mkdir(parents=True, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    bundle_id = f"triage_{ts}_{uuid.uuid4().hex[:8]}"
    bundle_path = out_dir / f"{bundle_id}.tar.gz"

    root = resolve_host_proc(proc_root)
    processes = collect_host_processes(proc_root=str(root), limit=1000)

    sockets_data: Dict[str, str] = {}
    for sock_file in ("net/tcp", "net/tcp6", "net/udp"):
        sp = root / sock_file
        if sp.exists():
            try:
                sockets_data[sock_file] = sp.read_text(encoding="utf-8", errors="ignore")[:65536]
            except Exception:
                pass

    file_hashes: List[Dict[str, Any]] = []
    for fpath in extra_files or []:
        fp = Path(fpath)
        if fp.exists() and fp.is_file():
            try:
                file_hashes.append({
                    "path": str(fp),
                    "size_bytes": fp.stat().st_size,
                    "sha256": _sha256_file(fp),
                })
            except Exception:
                pass

    system_meta = {
        "bundle_id": bundle_id,
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "proc_root": str(root),
        "process_count": len(processes),
    }

    with tempfile.TemporaryDirectory(prefix="seraph_triage_") as tmp:
        tmp_path = Path(tmp)
        artifacts = {
            "system_metadata.json": json.dumps(system_meta, indent=2),
            "processes.json": json.dumps(processes, indent=2),
            "sockets.json": json.dumps(sockets_data, indent=2),
            "file_hashes.json": json.dumps(file_hashes, indent=2),
        }
        manifest_entries: Dict[str, str] = {}
        for fname, content in artifacts.items():
            fp = tmp_path / fname
            fp.write_text(content, encoding="utf-8")
            manifest_entries[fname] = _sha256_file(fp)

        manifest = {
            "bundle_id": bundle_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "artifacts_sha256": manifest_entries,
        }
        (tmp_path / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        with tarfile.open(bundle_path, "w:gz") as tar:
            for item in sorted(tmp_path.iterdir()):
                tar.add(item, arcname=item.name)

    try:
        os.chmod(bundle_path, 0o600)
    except OSError:
        pass

    return {
        "captured": True,
        "bundle_id": bundle_id,
        "bundle_path": str(bundle_path),
        "bundle_sha256": _sha256_file(bundle_path),
        "size_bytes": bundle_path.stat().st_size,
        "process_count": len(processes),
        "manifest": manifest,
    }

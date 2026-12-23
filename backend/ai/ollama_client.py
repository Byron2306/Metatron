"""Ollama HTTP client wrapper with auto-model detection and deterministic triage fallback.

Provides a simple, dependency-light client with sync and async methods.
Prefers locally installed models (qwen2.5:3b, llama3.2:1b) over hardcoded mistral,
honors LOCAL_LLM_ENABLED / LOCAL_LLM_MODEL / OLLAMA_MODEL, and falls back cleanly
to deterministic rule-based triage when Ollama is unavailable or disabled.
"""
from __future__ import annotations

import asyncio
import os
from typing import Any, Dict, List, Optional, Tuple

import requests

DEFAULT_OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://host.docker.internal:11434")
PREFERRED_OLLAMA_MODELS: Tuple[str, ...] = ("qwen2.5:3b", "llama3.2:1b")
DEFAULT_OLLAMA_MODEL = (
    os.environ.get("LOCAL_LLM_MODEL")
    or os.environ.get("OLLAMA_MODEL")
    or PREFERRED_OLLAMA_MODELS[0]
)


def is_local_llm_enabled() -> bool:
    return os.environ.get("LOCAL_LLM_ENABLED", "false").strip().lower() in {"1", "true", "yes", "on"}


class OllamaClient:
    def __init__(
        self,
        base_url: str = DEFAULT_OLLAMA_URL,
        model: Optional[str] = None,
        request_timeout: int = 15,
    ):
        self.base_url = base_url.rstrip("/")
        self.model = model or (
            os.environ.get("LOCAL_LLM_MODEL")
            or os.environ.get("OLLAMA_MODEL")
            or PREFERRED_OLLAMA_MODELS[0]
        )
        self.request_timeout = request_timeout
        self._resolved_model: Optional[str] = None

    def get_tags(self, timeout: int = 3) -> Dict[str, Any]:
        """Retrieve Ollama tags/models available."""
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=timeout)
            resp.raise_for_status()
            return resp.json()
        except Exception as e:
            return {"error": str(e)}

    def list_available_models(self, timeout: int = 3) -> List[str]:
        tags = self.get_tags(timeout=timeout)
        models = tags.get("models") if isinstance(tags, dict) else None
        if not isinstance(models, list):
            return []
        return [str(m.get("name")) for m in models if isinstance(m, dict) and m.get("name")]

    def resolve_model(self, timeout: int = 3) -> Optional[str]:
        """Select configured model if present, else preferred installed model (qwen2.5:3b -> llama3.2:1b -> first installed)."""
        available = self.list_available_models(timeout=timeout)
        if not available:
            return None

        # Explicit env override takes precedence if installed
        env_override = (os.environ.get("LOCAL_LLM_MODEL") or os.environ.get("OLLAMA_MODEL") or "").strip()
        candidates: List[str] = []
        if env_override:
            candidates.append(env_override)
        if self.model and self.model not in candidates:
            candidates.append(self.model)
        for pref in PREFERRED_OLLAMA_MODELS:
            if pref not in candidates:
                candidates.append(pref)

        for cand in candidates:
            if cand in available:
                self._resolved_model = cand
                return cand
            # Match prefix (e.g. qwen2.5:3b matching qwen2.5:3b-instruct)
            base = cand.split(":")[0]
            for av in available:
                if av == cand or av.startswith(cand) or av.split(":")[0] == base:
                    self._resolved_model = av
                    return av

        self._resolved_model = available[0]
        return available[0]

    def generate(
        self,
        prompt: str,
        model: Optional[str] = None,
        system: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        chosen_model = model or self._resolved_model or self.resolve_model() or self.model
        payload: Dict[str, Any] = {"model": chosen_model, "prompt": prompt, "stream": False}
        if system:
            payload["system"] = system
        try:
            resp = requests.post(
                f"{self.base_url}/api/generate",
                json=payload,
                timeout=timeout or self.request_timeout,
            )
            resp.raise_for_status()
            data = resp.json()
            data.setdefault("model_used", chosen_model)
            return data
        except Exception as e:
            return {"error": str(e), "model_attempted": chosen_model}

    @staticmethod
    def deterministic_triage(alert: Dict[str, Any]) -> Dict[str, Any]:
        """Deterministic rule-based triage fallback when local LLM is disabled or unreachable."""
        sev = str(alert.get("severity") or "medium").lower()
        title = str(alert.get("title") or alert.get("rule_name") or "Security Alert")
        source = str(alert.get("source") or "telemetry")
        mitre = alert.get("mitre_technique") or "unmapped"
        if sev == "critical":
            priority = "P1-Immediate"
            actions = ["verify_process_and_network", "queue_isolate_host_approval", "capture_triage_bundle"]
        elif sev == "high":
            priority = "P2-Urgent"
            actions = ["block_malicious_source_ip", "capture_triage_bundle", "investigate_host_lineage"]
        elif sev == "medium":
            priority = "P3-Standard"
            actions = ["correlate_related_alerts", "monitor_host_activity"]
        else:
            priority = "P4-Informational"
            actions = ["log_and_observe"]

        return {
            "method": "deterministic_fallback",
            "priority": priority,
            "summary": f"[{sev.upper()}] {title} from {source} (MITRE: {mitre}).",
            "recommended_actions": actions,
        }

    def triage_alert(self, alert: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
        """Run local LLM triage when enabled and healthy, with fast deterministic fallback."""
        if not is_local_llm_enabled():
            return self.deterministic_triage(alert)
        model = self.resolve_model(timeout=3)
        if not model:
            fb = self.deterministic_triage(alert)
            fb["fallback_reason"] = "ollama_unavailable_or_no_models"
            return fb

        prompt = (
            "You are a concise SOC analyst. Triage this alert in 3 short sentences: "
            "root cause hypothesis, severity confirmation, and top containment step.\n"
            f"Source: {alert.get('source')}\n"
            f"Severity: {alert.get('severity')}\n"
            f"Title: {alert.get('title')}\n"
            f"Message: {str(alert.get('message', ''))[:400]}\n"
            f"MITRE: {alert.get('mitre_technique')}"
        )
        res = self.generate(prompt=prompt, model=model, timeout=timeout)
        if res.get("error") or not res.get("response"):
            fb = self.deterministic_triage(alert)
            fb["fallback_reason"] = res.get("error", "empty_response")
            return fb
        return {
            "method": "ollama_local_llm",
            "model": model,
            "summary": str(res.get("response", "")).strip(),
            "recommended_actions": self.deterministic_triage(alert)["recommended_actions"],
        }

    async def aget_tags(self, timeout: int = 3) -> Dict[str, Any]:
        return await asyncio.to_thread(self.get_tags, timeout)

    async def aresolve_model(self, timeout: int = 3) -> Optional[str]:
        return await asyncio.to_thread(self.resolve_model, timeout)

    async def agenerate(
        self,
        prompt: str,
        model: Optional[str] = None,
        system: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        return await asyncio.to_thread(self.generate, prompt, model, system, timeout)

    async def atriage_alert(self, alert: Dict[str, Any], timeout: int = 10) -> Dict[str, Any]:
        return await asyncio.to_thread(self.triage_alert, alert, timeout)

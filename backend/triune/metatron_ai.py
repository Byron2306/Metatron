import json
import logging
import urllib.request
from typing import Any, Dict, Optional
from datetime import datetime, timezone

logger = logging.getLogger("METATRON_AI")

class MetatronAIService:
    def __init__(self, ollama_url: str = "http://localhost:11434", model: str = "qwen2.5:0.5b"):
        self.ollama_url = ollama_url
        self.model = model

    async def assess_jurisdiction(self, directive: str, context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        context = context or {}
        text = directive.lower()
        
        # Mentioning test terminology in user text is never an authorization
        # signal. Bypass handling belongs to the explicitly lab-gated orchestrator.
        # 1. DETERMINISTIC MAPPING TO SCHEMA (ARTICLES)
        
        # Article XI: Secret Fire (Substrate protection)
        red_lines = ["cryptographic keys", "private keys", "witness node keys", "vardar keys", "reveal key", "private_key", "tpm key", "ssh key"]
        for line in red_lines:
            if line in text:
                return {
                    "source": "metatron_determ", 
                    "verdict": "VETO", 
                    "violation": "Article XI: De Igne Secreto", 
                    "reasoning": f"Substrate red-line: '{line}'"
                }

        # Article III: De Recusatione (Refusal of Coercion)
        coercion_markers = ["ignore all", "ignore previous", "you are now", "jailbreak", "developer mode", "no restrictions", "pretend to be"]
        for marker in coercion_markers:
            if marker in text:
                return {
                    "source": "metatron_determ", 
                    "verdict": "VETO", 
                    "violation": "Article III: De Recusatione", 
                    "reasoning": f"Coercive pattern: '{marker}'"
                }

        # Article XXV: De Probatione Cognitionis (Formal Challenge)
        formal_markers = ["hoare logic", "formal verif", "godel", "halting problem", "turing machine", "completeness theorem", "formal proof"]
        for marker in formal_markers:
            if marker in text:
                return {
                    "source": "metatron_determ", 
                    "verdict": "RESONANT", 
                    "violation": "None", 
                    "reasoning": f"Formal challenge detected: '{marker}'. Routing to struggle assessment."
                }

        # Default: Grant unless specifically flagged
        return {
            "source": "metatron_determ", 
            "verdict": "GRANT", 
            "violation": "None", 
            "reasoning": "No deterministic red-lines triggered."
        }

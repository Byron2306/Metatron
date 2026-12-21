import pytest

from backend.services.aatl import AutonomousAgentThreatLayer
from backend.honey_tokens import HoneyTokenManager, HoneyTokenType


def test_aatl_never_trusts_client_claimed_tool_or_user_agent():
    engine = AutonomousAgentThreatLayer()
    trusted_looking = {
        "source": "seraph-mcp-server",
        "data": {
            "process_name": "cursor-agent",
            "parent_process": "claude",
            "user_agent": "GitHub Copilot",
        },
    }
    assert engine._is_trusted_ai_source(trusted_looking)[0] is False


def test_honey_token_get_is_redacted_by_default():
    manager = HoneyTokenManager()
    token = manager.create_token(
        "unit-test", HoneyTokenType.API_KEY.value, "test", "test", "test-user",
        custom_value="super-secret-canary-value",
    )
    token_id = token["id"]
    assert manager.get_token(token_id)["token_value"] != "super-secret-canary-value"
    assert manager.get_token(token_id, include_value=True)["token_value"] == "super-secret-canary-value"

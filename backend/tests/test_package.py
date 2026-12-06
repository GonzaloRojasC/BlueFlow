"""Smoke tests for the BlueFlow backend package skeleton."""

import blueflow


def test_package_exposes_version():
    assert blueflow.__version__ == "0.1.0"


def test_agent_sdk_is_importable():
    from claude_agent_sdk import AgentDefinition, ClaudeAgentOptions

    assert AgentDefinition is not None
    assert ClaudeAgentOptions is not None

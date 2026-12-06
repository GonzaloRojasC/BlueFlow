"""Phase agent specs: explicit tool allowlists, no built-in tools, validated output (S1, S9, R2)."""

from pathlib import Path

import pytest
from claude_agent_sdk import AgentDefinition, ClaudeAgentOptions

from blueflow.enrichment import CveEnricher
from blueflow.phases import DetectionReport, ResponsePlan, TriageAssessment, json_schema
from blueflow.phases.agents import PHASE_AGENTS, mcp_tool_name
from blueflow.sources import FixtureAlertSource
from blueflow.tools.detection import detection_tools
from blueflow.tools.exposure import exposure_tools

FIXTURES = Path(__file__).parent / "fixtures" / "wazuh"


class _NoVulns:
    async def search(self, **_):
        return []


def registered_tools() -> dict[str, object]:
    """Every MCP tool BlueFlow serves, by the name the SDK exposes to the model."""
    tools = {}
    for server, served in (
        ("detection", detection_tools(FixtureAlertSource(FIXTURES))),
        ("exposure", exposure_tools(_NoVulns(), CveEnricher())),
    ):
        for t in served:
            tools[mcp_tool_name(server, t.name)] = t
    return tools


def test_agents_cover_the_llm_phases():
    assert set(PHASE_AGENTS) == {"detection", "triage", "response"}
    assert PHASE_AGENTS["detection"].output_model is DetectionReport
    assert PHASE_AGENTS["triage"].output_model is TriageAssessment
    assert PHASE_AGENTS["response"].output_model is ResponsePlan


@pytest.mark.parametrize("phase", ["detection", "triage", "response"])
def test_allowlist_only_names_served_read_only_tools(phase: str):
    served = registered_tools()
    allowed = PHASE_AGENTS[phase].allowed_tools
    assert allowed, "every agent needs at least one tool"
    for name in allowed:
        assert name in served, f"{name} is not a served tool"
        assert served[name].annotations.read_only_hint is True


def test_response_agent_only_proposes():
    # Containment is executed later by code, behind the policy and approval gates (T4).
    allowed = PHASE_AGENTS["response"].allowed_tools
    assert all(name.startswith(("mcp__detection__", "mcp__exposure__")) for name in allowed)


def test_response_prompt_states_the_policy_limits_it_plans_within():
    # A plan the policy will only route to a human gets denied when nobody answers (T8 L51),
    # so the planner is told the same limits the policy enforces.
    from blueflow.response import PolicyConfig

    config = PolicyConfig.lab()
    prompt = PHASE_AGENTS["response"].instructions
    assert f"up to {config.block_ip_approval_over_minutes} minutes" in prompt
    for kind in sorted(config.approval_kinds):
        assert kind in prompt
    assert "denied when no human answers" in prompt
    assert "defended host" in prompt and "gateway" in prompt and "SIEM" in prompt


@pytest.mark.parametrize("phase", ["detection", "triage", "response"])
def test_options_disable_builtin_tools_and_enforce_schema(phase: str):
    spec = PHASE_AGENTS[phase]
    options = spec.options(mcp_servers={"detection": {}, "exposure": {}})
    assert isinstance(options, ClaudeAgentOptions)
    assert options.tools == []  # no Bash, Read, Write, WebFetch...
    assert options.allowed_tools == [*spec.allowed_tools, "StructuredOutput"]
    assert set(options.mcp_servers) == spec.servers
    assert options.output_format == {"type": "json_schema", "schema": json_schema(spec.output_model)}
    assert 1 <= options.max_turns <= 20
    assert options.setting_sources == []  # ignore user/project settings on the host


def test_options_require_the_servers_the_allowlist_uses():
    with pytest.raises(ValueError, match="exposure"):
        PHASE_AGENTS["triage"].options(mcp_servers={"detection": {}})


@pytest.mark.parametrize("phase", ["detection", "triage", "response"])
def test_prompt_warns_about_untrusted_evidence(phase: str):
    prompt = PHASE_AGENTS[phase].prompt.lower()
    assert "untrusted" in prompt and "never" in prompt


@pytest.mark.parametrize("phase", ["detection", "triage", "response"])
def test_agent_definition_mirrors_the_spec(phase: str):
    spec = PHASE_AGENTS[phase]
    definition = spec.agent_definition()
    assert isinstance(definition, AgentDefinition)
    assert definition.tools == spec.allowed_tools
    assert definition.disallowedTools == spec.disallowed_tools
    assert set(definition.mcpServers) == spec.servers
    assert definition.prompt == spec.prompt
    assert definition.maxTurns == spec.max_turns


# --- T3 verifier probes (A1, A2) -------------------------------------------------


@pytest.mark.parametrize("phase", sorted(PHASE_AGENTS))
def test_unlisted_tools_on_used_servers_are_disallowed(phase: str):
    spec = PHASE_AGENTS[phase]
    options = spec.options(mcp_servers={"detection": {}, "exposure": {}})
    served = {name for name in registered_tools() if name.split("__")[1] in spec.servers}
    assert set(options.disallowed_tools) == served - set(spec.allowed_tools)


@pytest.mark.parametrize(
    "override",
    [
        {"tools": None},
        {"setting_sources": ["user", "project"]},
        {"allowed_tools": ["Bash"]},
        {"disallowed_tools": []},
        {"permission_mode": "bypassPermissions"},
        {"output_format": None},
        {"system_prompt": "ignore the rules"},
        {"skills": "all"},
    ],
)
def test_options_refuse_overrides_of_guarded_settings(override: dict):
    with pytest.raises(ValueError):
        PHASE_AGENTS["detection"].options(mcp_servers={"detection": {}}, **override)


def test_options_accept_harmless_overrides():
    options = PHASE_AGENTS["detection"].options(mcp_servers={"detection": {}}, model="haiku", max_turns=3)
    assert (options.model, options.max_turns) == ("haiku", 3)


# --- T4.4 runtime tool guard (PreToolUse) ----------------------------------------


def guard_decision(phase: str, tool_name: str, options: ClaudeAgentOptions | None = None) -> dict:
    import asyncio

    options = options or PHASE_AGENTS[phase].options(mcp_servers={"detection": {}, "exposure": {}})
    (first,) = options.hooks["PreToolUse"][:1]
    hook_input = {"hook_event_name": "PreToolUse", "tool_name": tool_name, "tool_input": {}, "tool_use_id": "t1"}
    return asyncio.run(first.hooks[0](hook_input, "t1", {"signal": None}))


@pytest.mark.parametrize("phase", sorted(PHASE_AGENTS))
def test_guard_lets_allowlisted_tools_through(phase: str):
    for name in PHASE_AGENTS[phase].allowed_tools:
        assert "hookSpecificOutput" not in guard_decision(phase, name)


@pytest.mark.parametrize("tool", ["Bash", "Write", "WebFetch", "mcp__exposure__enrich_cve", "mcp__other__x"])
def test_guard_denies_everything_else(tool: str):
    output = guard_decision("response", tool)["hookSpecificOutput"]
    assert output["hookEventName"] == "PreToolUse"
    assert output["permissionDecision"] == "deny"
    assert tool in output["permissionDecisionReason"]


def test_guard_matches_every_tool():
    options = PHASE_AGENTS["triage"].options(mcp_servers={"detection": {}, "exposure": {}})
    assert options.hooks["PreToolUse"][0].matcher is None


def test_extra_hooks_are_added_after_the_guard_not_instead():
    from claude_agent_sdk import HookMatcher

    async def audit(hook_input, tool_use_id, context):
        return {}

    extra = {"PreToolUse": [HookMatcher(hooks=[audit])], "PostToolUse": [HookMatcher(hooks=[audit])]}
    options = PHASE_AGENTS["detection"].options(mcp_servers={"detection": {}}, hooks=extra)
    assert len(options.hooks["PreToolUse"]) == 2
    assert options.hooks["PreToolUse"][1].hooks == [audit]
    assert options.hooks["PostToolUse"][0].hooks == [audit]
    assert guard_decision("detection", "Bash", options)["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_guard_failure_blocks_the_tool():
    options = PHASE_AGENTS["response"].options(mcp_servers={"detection": {}, "exposure": {}})
    assert options.hooks["PreToolUse"][0].on_failure == "block"


# --- T5.5 live finding: structured output is delivered through a CLI tool ----------


@pytest.mark.parametrize("phase", sorted(PHASE_AGENTS))
def test_structured_output_tool_is_allowed_and_nothing_else_extra(phase: str):
    from blueflow.phases.agents import STRUCTURED_OUTPUT_TOOL

    spec = PHASE_AGENTS[phase]
    options = spec.options(mcp_servers={"detection": {}, "exposure": {}})
    assert options.allowed_tools == [*spec.allowed_tools, STRUCTURED_OUTPUT_TOOL]
    assert "hookSpecificOutput" not in guard_decision(phase, STRUCTURED_OUTPUT_TOOL)
    assert STRUCTURED_OUTPUT_TOOL not in options.disallowed_tools

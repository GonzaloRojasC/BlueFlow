"""Model selector (UI v2 T1, S6/S7): a closed allowlist, haiku by default, validated on the server."""

import asyncio
import json

import pytest

from blueflow import cli
from blueflow.events import EventBus
from blueflow.models import ALLOWED_MODELS, DEFAULT_MODEL, validate_model
from blueflow.orchestrator.runner import PhaseRun, PhaseRunner
from blueflow.service import BlueFlowService, UiApprovals

HOSTILE = [
    "",
    "Opus",
    "HAIKU",
    "opus ",
    "haiku\n",
    "claude-opus-4-1",
    "opus; rm -rf /",
    "--model",
    "gpt-4",
    "sonnet\x00",
    "ｏｐｕｓ",
]


def test_the_allowlist_is_closed_and_haiku_is_the_default():
    assert ALLOWED_MODELS == ("haiku", "sonnet", "opus")
    assert DEFAULT_MODEL == "haiku"
    assert cli.DEFAULT_MODEL == DEFAULT_MODEL


@pytest.mark.parametrize("name", ["haiku", "sonnet", "opus"])
def test_allowed_models_pass(name):
    assert validate_model(name) == name


@pytest.mark.parametrize("name", [*HOSTILE, None, 5, ["opus"], b"opus"])
def test_anything_else_is_refused(name):
    with pytest.raises(ValueError):
        validate_model(name)


# --- the run message -------------------------------------------------------------------


def service():
    bus = EventBus()
    calls: list[tuple[int, str | None]] = []

    async def run(since_minutes, model):
        calls.append((since_minutes, model))

    return BlueFlowService(bus, run=run, approvals=UiApprovals(bus)), calls


@pytest.mark.parametrize("model", ["haiku", "sonnet", "opus"])
def test_a_run_request_may_choose_an_allowed_model(model):
    svc, calls = service()

    async def scenario():
        reply = await svc.handle(json.dumps({"type": "run", "since_minutes": 15, "model": model}))
        await svc.wait_idle()
        return reply

    assert asyncio.run(scenario()) == {"type": "ack", "run": "started"}
    assert calls == [(15, model)]


def test_a_run_request_without_a_model_leaves_the_choice_to_the_service_default():
    svc, calls = service()

    async def scenario():
        await svc.handle(json.dumps({"type": "run", "since_minutes": 15}))
        await svc.wait_idle()

    asyncio.run(scenario())
    assert calls == [(15, None)]


@pytest.mark.parametrize("model", [*HOSTILE, 5, True, ["opus"], {"name": "opus"}])
def test_a_run_request_with_any_other_model_is_refused_and_nothing_runs(model):
    svc, calls = service()

    async def scenario():
        reply = await svc.handle(json.dumps({"type": "run", "since_minutes": 15, "model": model}))
        await svc.wait_idle()
        return reply

    assert asyncio.run(scenario())["type"] == "error"
    assert calls == [] and not svc.running


# --- the model reaches the agents ------------------------------------------------------


def test_the_phase_runner_exposes_its_model():
    assert PhaseRunner({}, model="sonnet").model == "sonnet"
    assert PhaseRunner({}).model is None


def test_the_run_announces_the_model_of_its_runner():
    from test_orchestrator import ScriptedRunner, orchestrator

    class Sonnet(ScriptedRunner):
        model = "sonnet"

    bus = EventBus()
    orch, _ = orchestrator(Sonnet(detection=["boom"]))
    orch._events = bus
    asyncio.run(orch.handle(since_minutes=30))
    (started,) = [e for e in bus.recent() if e.kind == "run_started"]
    assert started.data == {"since_minutes": 30, "model": "sonnet"}


def test_a_run_without_a_model_keeps_its_old_event_shape():
    from test_orchestrator import ScriptedRunner, orchestrator

    bus = EventBus()
    orch, _ = orchestrator(ScriptedRunner(detection=["boom"]))
    orch._events = bus
    asyncio.run(orch.handle(since_minutes=30))
    (started,) = [e for e in bus.recent() if e.kind == "run_started"]
    assert started.data == {"since_minutes": 30}


def test_serve_builds_one_runner_per_run_with_the_requested_or_default_model():
    asked: list[str] = []

    class Fake:
        def __init__(self, model):
            self.model = model

        async def run(self, agent, task):
            return PhaseRun(agent.phase, error="stop here")

    def factory(model):
        asked.append(model)
        return Fake(model)

    class Gate:  # the run stops at detection, the gate is never used
        pass

    run = cli.make_run(factory, Gate(), EventBus(), None, default_model="sonnet")
    asyncio.run(run(5, None))
    asyncio.run(run(5, "opus"))
    assert asked == ["sonnet", "opus"]

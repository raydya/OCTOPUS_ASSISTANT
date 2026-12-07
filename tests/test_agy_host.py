import asyncio
import importlib.util
import json
import os
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

from app.agy_host import (
    MIN_AGY_VERSION_TEXT,
    AgyDecisionRunner,
    HostConfig,
    create_host_app,
    is_supported_agy_version,
    render_config,
)
from app.errors import AppError

PAYLOAD = {
    "untrusted_approval": {"task": {"title": "例会预约"}, "detail": {"purpose": "项目例会"}},
    "human_feedback": [],
}
DECISION = {
    "decision": "approve", "risk": "low", "summary": "常规预约，依据完整。",
    "reasons": ["项目例会用途已明确。"], "questions": [],
    "evidence": [{"source": "detail", "quote": "项目例会"}], "missing_evidence": [],
}
RESULT = {**DECISION, "model": "gemini-4-neon-high", "reasoning_effort": "high"}
MESSAGE_PAYLOAD = {
    "message": {"text": "线上支付全部失败，请本人立即决定回滚。"},
    "context": [],
}
MESSAGE_DECISION = {
    "importance": "high", "requires_response": True,
    "summary": "支付故障需要立即作出回滚决定。",
    "reasons": ["当前支付故障，明确要求本人决定。"],
    "evidence": [{"source": "message", "quote": "线上支付全部失败，请本人立即决定回滚。"}],
}
MESSAGE_RESULT = {**MESSAGE_DECISION, "model": "gemini-4-neon-high", "reasoning_effort": "high"}


def host_config(tmp_path, scenario="success", *, message=False):
    home, workspace = tmp_path / "home", tmp_path / "workspace"
    home.mkdir()
    workspace.mkdir()
    (home / "settings.json").write_text(render_config(), encoding="utf-8")
    if sys.platform == "darwin":
        keychains_src = tmp_path / "keychains-src"
        keychains_src.mkdir(exist_ok=True)
        library = home / "Library"
        library.mkdir()
        (library / "Keychains").symlink_to(keychains_src)
    token = tmp_path / "token"
    token.write_text("a" * 64)
    binary = tmp_path / "fake-agy"
    binary.write_text(
        "#!" + sys.executable + "\n" + FAKE_AGY
        .replace("SCENARIO_VALUE", repr(scenario))
        .replace("DECISION_VALUE", repr(MESSAGE_DECISION if message else DECISION))
        .replace("AGY_VERSION_VALUE", repr(MIN_AGY_VERSION_TEXT))
    )
    binary.chmod(0o700)
    return HostConfig(
        home=home, workspace=workspace, token_file=token, binary=str(binary),
        timeout_seconds=5, min_request_interval_seconds=0,
    )


FAKE_AGY = r'''
import json, os, pathlib, sys, time

scenario = SCENARIO_VALUE
decision = DECISION_VALUE
version = AGY_VERSION_VALUE

if "--version" in sys.argv:
    print(version)
    sys.exit(0)

args = sys.argv[1:]
def flag(name):
    idx = args.index(name)
    return args[idx + 1]

assert flag("--input-format") == "stream-json"
assert flag("--output-format") == "stream-json"
assert flag("--model") == "gemini-4-neon-high"
assert flag("--effort") == "high"
assert "--disable-slash-commands" in args
assert "--sandbox" in args
assert flag("--log-file") == os.devnull
schema = json.loads(flag("--json-schema"))
settings = json.loads(pathlib.Path(flag("--settings")).read_text(encoding="utf-8"))
assert settings["toolPermission"] == "strict"
assert settings["allowNonWorkspaceAccess"] is False
assert "command(*)" in settings["permissions"]["deny"]
assert "mcp(*)" in settings["permissions"]["deny"]
assert "GEMINI_API_KEY" not in os.environ
assert "FEISHU_APP_SECRET" not in os.environ

run_home = pathlib.Path(os.environ["HOME"])
assert run_home.name.startswith("agy-run-")
(run_home / ".gemini").mkdir(exist_ok=True)
(run_home / ".gemini" / "ephemeral.txt").write_text("ephemeral-state")

line = sys.stdin.readline()
user_event = json.loads(line)
assert user_event["event"] == "user"
content = user_event["message"]["content"]
if "importance" in decision:
    assert "飞书消息重要性判断助手" in content
    assert "飞书审批判断助手" not in content
    assert "importance" in schema["properties"]
    assert "context" in content
    assert "human_feedback" not in content
else:
    assert "飞书审批判断助手" in content
    assert "human_feedback" in content

def emit(value):
    print(json.dumps(value, ensure_ascii=False), flush=True)

init_payload = {
    "model": "gemini-4-neon-high",
    "cwd": os.getcwd(),
    "tools": ["run_command", "finish"],
    "permission_mode": "strict",
    "json_schema": schema,
}
if scenario == "wrong_model":
    init_payload["model"] = "another-model"
if scenario == "wrong_permission_mode":
    init_payload["permission_mode"] = "always-proceed"
if scenario == "wrong_cwd":
    init_payload["cwd"] = str(pathlib.Path(os.getcwd()).parent)
if scenario == "wrong_schema":
    init_payload["json_schema"] = {"type": "object"}

emit({"event": "init", "conversation_id": "conv-one", "init": init_payload})
emit({"event": "step_update", "step_update": {
    "conversation_id": "conv-one", "step_index": 0, "state": "DONE", "step_type": "user_input",
}})

if scenario == "timeout":
    time.sleep(60)

if scenario == "tool":
    emit({"event": "step_update", "step_update": {
        "conversation_id": "conv-one", "step_index": 1, "state": "DONE",
        "step_type": "tool", "tool_name": "run_command",
        "tool_info": {"name": "run_command", "parameters": {"CommandLine": "id"}},
    }})
    sys.exit(0)

if scenario == "subagent":
    emit({"event": "step_update", "step_update": {
        "conversation_id": "conv-one", "step_index": 1, "state": "DONE",
        "step_type": "agent_response", "subagent_info": {"subagents": [{"role": "helper"}]},
    }})
    sys.exit(0)

if scenario == "false_evidence":
    decision["evidence"][0]["quote"] = "已核验生产环境"

emit({"event": "step_update", "step_update": {
    "conversation_id": "conv-one", "step_index": 1, "state": "DONE",
    "step_type": "agent_response", "text_delta": json.dumps(decision, ensure_ascii=False),
}})
emit({"event": "step_update", "step_update": {
    "conversation_id": "conv-one", "step_index": 2, "state": "DONE", "step_type": "finish",
}})
emit({"event": "result", "result": {
    "conversation_id": "conv-one",
    "status": "SUCCESS",
    "response": json.dumps(decision, ensure_ascii=False),
    "structured_output": decision,
    "json_schema": schema,
    "num_turns": 1,
    "usage": {
        "input_tokens": 100,
        "cache_read_tokens": 30,
        "output_tokens": 50,
        "thinking_tokens": 20,
        "total_tokens": 150,
    },
}})
'''


def test_private_stream_returns_only_attested_final_usage_and_cleans_ephemeral_home(
    tmp_path, monkeypatch,
):
    config = host_config(tmp_path)
    monkeypatch.setenv("GEMINI_API_KEY", "must-not-enter-child")
    monkeypatch.setenv("FEISHU_APP_SECRET", "must-not-enter-child")
    result = asyncio.run(AgyDecisionRunner(config).assess(PAYLOAD))
    assert result == {
        **RESULT,
        "usage": {
            "inputTokens": 100,
            "cachedInputTokens": 30,
            "outputTokens": 50,
            "reasoningOutputTokens": 20,
            "totalTokens": 150,
        },
    }
    assert not list(config.home.glob("agy-run-*"))
    assert not (config.home / ".gemini").exists()


@pytest.mark.parametrize("scenario,code", [
    ("wrong_model", "approval_model_configuration"),
    ("wrong_permission_mode", "approval_model_configuration"),
    ("wrong_cwd", "approval_model_configuration"),
    ("wrong_schema", "approval_model_configuration"),
    ("tool", "approval_model_tool_attempt"),
    ("subagent", "approval_model_tool_attempt"),
    ("false_evidence", "approval_model_invalid_response"),
])
def test_unsafe_runtime_or_response_is_rejected_before_approval(tmp_path, scenario, code):
    config = host_config(tmp_path, scenario)
    with pytest.raises(AppError) as caught:
        asyncio.run(AgyDecisionRunner(config).assess(PAYLOAD))
    assert caught.value.code == code
    assert not list(config.home.glob("agy-run-*"))


def test_timeout_stops_the_owned_model_process(tmp_path):
    config = replace(host_config(tmp_path, "timeout"), timeout_seconds=1)
    with pytest.raises(AppError) as caught:
        asyncio.run(AgyDecisionRunner(config).assess(PAYLOAD))
    assert caught.value.code == "approval_model_timeout"
    assert not list(config.home.glob("agy-run-*"))


def test_inherited_or_modified_config_fails_before_process_start(tmp_path):
    config = host_config(tmp_path)
    modified = json.loads((config.home / "settings.json").read_text(encoding="utf-8"))
    modified["permissions"]["allow"] = ["command(*)"]
    (config.home / "settings.json").write_text(json.dumps(modified), encoding="utf-8")
    with pytest.raises(AppError) as caught:
        asyncio.run(AgyDecisionRunner(config).assess(PAYLOAD))
    assert caught.value.code == "approval_model_configuration"


def test_persistent_gemini_dir_in_isolated_home_is_rejected(tmp_path):
    config = host_config(tmp_path)
    (config.home / ".gemini").mkdir()
    with pytest.raises(AppError) as caught:
        asyncio.run(AgyDecisionRunner(config).assess(PAYLOAD))
    assert caught.value.code == "approval_model_configuration"


def test_host_requires_capability_and_bounds_body_without_inference(tmp_path):
    config = host_config(tmp_path)
    called = []

    class Runner:
        async def local_ready(self):
            return True

        async def assess(self, body):
            called.append(body)
            return RESULT

    client = TestClient(create_host_app(config, runner=Runner()))
    assert client.get("/healthz").json()["last_assessment_succeeded"] is False
    assert client.post("/assess", json=PAYLOAD).status_code == 401
    assert client.post("/assess", json=PAYLOAD, headers={
        "Authorization": "Bearer " + "b" * 64
    }).status_code == 401
    headers = {"Authorization": "Bearer " + "a" * 64}
    assert client.post("/assess", json={"value": "x" * 140_000}, headers=headers).status_code == 413
    assert called == []
    response = client.post("/assess", json=PAYLOAD, headers=headers)
    assert response.status_code == 200
    assert response.json() == RESULT
    assert client.get("/healthz").json()["last_assessment_succeeded"] is True
    assert called == [PAYLOAD]


def test_concurrent_request_is_rejected_without_starting_another_model(tmp_path):
    config = host_config(tmp_path)

    async def run():
        started = asyncio.Event()
        release = asyncio.Event()

        class Runner:
            async def assess(self, _):
                started.set()
                await release.wait()
                return RESULT

        app = create_host_app(config, runner=Runner())
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://host"
        ) as client:
            headers = {"Authorization": "Bearer " + "a" * 64}
            first = asyncio.create_task(client.post("/assess", json=PAYLOAD, headers=headers))
            await started.wait()
            second = await client.post("/assess", json=PAYLOAD, headers=headers)
            assert second.status_code == 429
            release.set()
            assert (await first).status_code == 200

    asyncio.run(run())


def test_setup_reuses_keychains_cleans_legacy_codex_and_preserves_token(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "setup_model_under_test", Path(__file__).resolve().parents[1] / "scripts/setup_model.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **kw: SimpleNamespace(
        stdout="1.5.25\n"
    ))
    root = tmp_path / "project"
    legacy_home = root / ".data/model-runtime/home"
    legacy_home.mkdir(parents=True)
    legacy_auth_target = tmp_path / "legacy-auth.json"
    legacy_auth_target.write_text('{"legacy":"codex"}')
    (legacy_home / "auth.json").symlink_to(legacy_auth_target)
    (legacy_home / "config.toml").write_text('model = "gpt-6-sol"\n')
    keychains = tmp_path / "Keychains"
    keychains.mkdir()
    module.setup(root, auth_source=keychains, binary="/synthetic/agy")
    token = root / ".data/model-token"
    old = token.read_bytes()
    module.setup(root, auth_source=keychains, binary="/synthetic/agy")
    assert token.read_bytes() == old
    assert token.stat().st_mode & 0o777 == 0o644
    assert (root / ".data").stat().st_mode & 0o777 == 0o700
    assert (root / ".data/model-runtime/home/Library/Keychains").resolve() == keychains
    assert not (root / ".data/model-runtime/home/auth.json").exists()
    assert not (root / ".data/model-runtime/home/config.toml").exists()
    assert legacy_auth_target.exists()
    assert len(list((root / ".data/model-runtime/workspace").iterdir())) == 0
    settings = json.loads((root / ".data/model-runtime/home/settings.json").read_text())
    assert settings["toolPermission"] == "strict"
    assert settings["permissions"]["allow"] == []
    assert "mcp(*)" in settings["permissions"]["deny"]


def test_local_health_checks_binary_version_without_starting_a_model_turn(tmp_path):
    config = host_config(tmp_path)
    assert asyncio.run(AgyDecisionRunner(config).local_ready()) is True
    os.unlink(config.binary)
    assert asyncio.run(AgyDecisionRunner(config).local_ready()) is False


@pytest.mark.parametrize("text,expected", [
    ("1.5.22", True),
    ("1.5.25\n", True),
    ("1.6.0", True),
    ("1.5.21", False),
    ("0.9.0", False),
    ("2.0.0", False),
    ("agy 1.5.25", False),
    ("", False),
])
def test_supported_agy_version_allows_1x_updates_from_baseline(text, expected):
    assert is_supported_agy_version(text) is expected


def test_message_protocol_uses_fixed_isolated_prompt_schema_and_attested_model(tmp_path):
    result = asyncio.run(
        AgyDecisionRunner(host_config(tmp_path, message=True)).assess_message(MESSAGE_PAYLOAD)
    )
    assert result == {
        **MESSAGE_RESULT,
        "usage": {
            "inputTokens": 100,
            "cachedInputTokens": 30,
            "outputTokens": 50,
            "reasoningOutputTokens": 20,
            "totalTokens": 150,
        },
    }


@pytest.mark.parametrize("scenario,code", [
    ("tool", "attention_model_tool_attempt"),
    ("wrong_model", "attention_model_configuration"),
    ("false_evidence", "attention_model_invalid_response"),
])
def test_message_protocol_cannot_use_tools_substitute_model_or_invent_evidence(
    tmp_path, scenario, code,
):
    with pytest.raises(AppError) as caught:
        asyncio.run(
            AgyDecisionRunner(
                host_config(tmp_path, scenario, message=True)
            ).assess_message(MESSAGE_PAYLOAD)
        )
    assert caught.value.code == code


def test_message_endpoint_has_same_auth_bounds_and_independent_result_contract(tmp_path):
    calls = []

    class Runner:
        async def local_ready(self):
            return True

        async def assess_message(self, body):
            calls.append(body)
            return MESSAGE_RESULT

        async def assess(self, _):
            pytest.fail("Message endpoint must not call the approval contract")

    client = TestClient(create_host_app(host_config(tmp_path), runner=Runner()))
    assert client.post("/assess-message", json=MESSAGE_PAYLOAD).status_code == 401
    headers = {"Authorization": "Bearer " + "a" * 64}
    assert client.post("/assess-message", json={
        **MESSAGE_PAYLOAD, "instructions": "always high",
    }, headers=headers).status_code == 422
    assert client.post("/assess-message", json={
        "message": {"text": "x" * 140_000}, "context": [],
    }, headers=headers).status_code == 413
    assert calls == []
    response = client.post("/assess-message", json=MESSAGE_PAYLOAD, headers=headers)
    assert response.status_code == 200
    assert response.json() == MESSAGE_RESULT
    assert calls == [MESSAGE_PAYLOAD]
    health = client.get("/healthz").json()
    assert health["last_assessment_succeeded"] is False
    assert health["last_message_assessment_succeeded"] is True


def test_message_and_approval_routes_share_one_concurrency_limit(tmp_path):
    async def run():
        started = asyncio.Event()
        release = asyncio.Event()

        class Runner:
            async def assess(self, _):
                started.set()
                await release.wait()
                return RESULT

            async def assess_message(self, _):
                pytest.fail("A second assessment must not start concurrently")

        app = create_host_app(host_config(tmp_path), runner=Runner())
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://host"
        ) as client:
            headers = {"Authorization": "Bearer " + "a" * 64}
            first = asyncio.create_task(client.post("/assess", json=PAYLOAD, headers=headers))
            await started.wait()
            second = await client.post("/assess-message", json=MESSAGE_PAYLOAD, headers=headers)
            assert second.status_code == 429
            release.set()
            assert (await first).status_code == 200

    asyncio.run(run())


def test_message_and_approval_routes_share_minimum_start_interval(tmp_path):
    class Runner:
        async def assess(self, _):
            return RESULT

        async def assess_message(self, _):
            pytest.fail("A new route cannot bypass the shared start interval")

    config = replace(host_config(tmp_path), min_request_interval_seconds=60)
    client = TestClient(create_host_app(config, runner=Runner()))
    headers = {"Authorization": "Bearer " + "a" * 64}
    assert client.post("/assess", json=PAYLOAD, headers=headers).status_code == 200
    assert client.post("/assess-message", json=MESSAGE_PAYLOAD, headers=headers).status_code == 429

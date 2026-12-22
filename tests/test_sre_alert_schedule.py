import json
import plistlib
from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest

from scripts import sre_alert_schedule as schedule

DOMAIN = "gui/501"
SERVICE = f"{DOMAIN}/{schedule.LABEL}"


@pytest.fixture
def daemon_task(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setattr(schedule, "ROOT", root)
    monkeypatch.setattr(schedule, "RETRY_ATTEMPTS", 3)
    monkeypatch.setattr(schedule.time, "sleep", Mock())
    target = tmp_path / "LaunchAgents" / f"{schedule.LABEL}.plist"
    definition = {
        "Label": schedule.LABEL,
        "WorkingDirectory": str(root),
        "ProgramArguments": [
            str(root / ".venv/bin/python"),
            str(root / "scripts/sre_alert_monitor.py"),
            "--daemon",
        ],
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 15,
    }
    return target, definition


def existing(target, definition):
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(plistlib.dumps(definition))


def mock_launch(monkeypatch, target, commands):
    pending = list(commands)

    def run(argv, **kwargs):
        expected, returncode = pending.pop(0)
        assert argv == ["launchctl", *expected]
        output = f"{SERVICE} = {{\n\tpath = {target}\n\tstate = running\n\tpid = 4321\n}}"
        return CompletedProcess(argv, returncode, stdout=output, stderr="")

    monkeypatch.setattr(schedule.subprocess, "run", run)
    return pending


def test_install_is_idempotent(daemon_task, monkeypatch):
    target, definition = daemon_task
    existing(target, definition)
    previous_mtime = target.stat().st_mtime_ns
    pending = mock_launch(monkeypatch, target, [(["print", SERVICE], 0)])
    schedule.install(definition, DOMAIN, SERVICE, target)
    assert not pending
    assert target.stat().st_mtime_ns == previous_mtime


@pytest.mark.parametrize("foreign", ["directory", "program", "label"])
def test_install_and_stop_preserve_foreign_tasks(daemon_task, monkeypatch, foreign):
    target, definition = daemon_task
    if foreign == "directory":
        definition["WorkingDirectory"] = "/another/project"
    elif foreign == "program":
        definition["ProgramArguments"][1] = "/another/script.py"
    else:
        definition["Label"] = "com.octopus.assistant.artex-monitor"
    existing(target, definition)
    run = Mock(side_effect=AssertionError("must not call launchctl"))
    monkeypatch.setattr(schedule.subprocess, "run", run)
    for action in (
        lambda: schedule.install(definition, DOMAIN, SERVICE, target),
        lambda: schedule.stop(SERVICE, target),
    ):
        with pytest.raises(SystemExit, match="其他项目或程序"):
            action()
    run.assert_not_called()


def test_install_retries_and_sets_0600(daemon_task, monkeypatch):
    target, definition = daemon_task
    pending = mock_launch(
        monkeypatch,
        target,
        [
            (["print", SERVICE], 1),
            (["bootstrap", DOMAIN, str(target)], 5),
            (["bootstrap", DOMAIN, str(target)], 0),
        ],
    )
    schedule.install(definition, DOMAIN, SERVICE, target)
    assert not pending
    assert target.stat().st_mode & 0o777 == 0o600


def test_status_reports_daemon_and_monitor_state_without_leaking_env(daemon_task, monkeypatch):
    target, definition = daemon_task
    existing(target, definition)
    state_dir = schedule.ROOT / ".data" / "sre-alert-monitor"
    state_dir.mkdir(parents=True)
    (state_dir / "state.json").write_text(
        json.dumps(
            {
                "initialized": True,
                "chat_id": schedule.DEFAULT_CHAT_ID,
                "last_message_position": 7817,
                "last_poll_at": "2026-12-18T14:50:00+08:00",
                "owned_apps_count": 249,
                "processed_messages": {"om_1": {}},
            }
        ),
        encoding="utf-8",
    )
    output = (
        f"{SERVICE} = {{\n\tpath = {target}\n\tstate = running\n\tpid = 8899\n"
        "\truns = 1\n\tlast exit code = 0\n\tenvironment = {\n\t\tSECRET => private\n\t}\n}"
    )
    monkeypatch.setattr(
        schedule.subprocess,
        "run",
        lambda *a, **kw: CompletedProcess(a, 0, stdout=output, stderr="private"),
    )
    result = schedule.status(SERVICE, target)
    assert result["registered"] is True
    assert result["mode"] == "persistent daemon"
    assert result["pid"] == 8899
    assert result["monitor_state"]["last_message_position"] == 7817
    assert result["monitor_state"]["processed_count"] == 1
    assert "private" not in json.dumps(result)
    assert "SECRET" not in json.dumps(result)


def test_safe_loopback_proxy_env_filters_credentials_and_remote_hosts():
    env = {
        "http_proxy": "http://127.0.0.1:7890",
        "https_proxy": "http://user:pass@127.0.0.1:7890",
        "all_proxy": "socks5://localhost:7891",
        "HTTP_PROXY": "http://10.0.0.5:8080",
        "no_proxy": "localhost,127.0.0.1,.aihuishou.com",
        "NO_PROXY": "bad value with spaces",
        "API_TOKEN": "top-secret",
    }
    filtered = schedule.safe_loopback_proxy_env(env)
    assert filtered == {
        "http_proxy": "http://127.0.0.1:7890",
        "all_proxy": "socks5://localhost:7891",
        "no_proxy": "localhost,127.0.0.1,.aihuishou.com",
    }


def test_make_definition_preserves_symlinks_and_daemon_settings(daemon_task):
    python = schedule.ROOT / ".venv/bin/python"
    script = schedule.ROOT / "scripts/sre_alert_monitor.py"
    lark_target = schedule.ROOT / "nvm-lib/node_modules/@larksuite/cli/scripts/run.js"
    lark_bin = schedule.ROOT / "nvm-bin/lark-cli"
    cockpit_bin = schedule.ROOT / "brew-bin/cockpit"
    agy_bin = schedule.ROOT / "local-bin/agy"
    ve_bin = schedule.ROOT / "nvm-bin/ve"
    aliyun_bin = schedule.ROOT / "brew-bin/aliyun"
    glab_bin = schedule.ROOT / "brew-bin/glab"

    for path in (python, script, lark_target, cockpit_bin, agy_bin, ve_bin, aliyun_bin, glab_bin):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        path.chmod(0o700)
    lark_bin.symlink_to(lark_target)

    definition = schedule.make_definition(
        lark_cli_path=str(lark_bin),
        cockpit_path=str(cockpit_bin),
        agy_path=str(agy_bin),
        ve_path=str(ve_bin),
        aliyun_path=str(aliyun_bin),
        glab_path=str(glab_bin),
        rere_dir=str(schedule.ROOT / "rere"),
        proxy_environ={"https_proxy": "http://127.0.0.1:7890"},
    )
    assert definition["Label"] == schedule.LABEL
    assert definition["RunAtLoad"] is True
    assert definition["KeepAlive"] is True
    assert definition["ThrottleInterval"] == 15
    assert definition["ProcessType"] == "Standard"
    assert definition["EnvironmentVariables"]["https_proxy"] == "http://127.0.0.1:7890"
    assert ".aihuishou.com" in definition["EnvironmentVariables"]["no_proxy"]
    assert str(lark_bin.absolute().parent) in definition["EnvironmentVariables"]["PATH"]
    assert str(lark_bin.absolute()) in definition["ProgramArguments"]
    assert str(cockpit_bin.absolute()) in definition["ProgramArguments"]
    assert str(agy_bin.absolute()) in definition["ProgramArguments"]
    assert str(aliyun_bin.absolute()) in definition["ProgramArguments"]
    assert str(glab_bin.absolute()) in definition["ProgramArguments"]
    assert "--wiki-parent" in definition["ProgramArguments"]
    assert schedule.DEFAULT_WIKI_PARENT in definition["ProgramArguments"]
    assert definition["StandardOutPath"].endswith("/.data/sre-alert-monitor/daemon.stdout.log")

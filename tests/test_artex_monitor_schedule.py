import json
import plistlib
from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest

from scripts import artex_monitor_schedule as schedule

DOMAIN = "gui/501"
SERVICE = f"{DOMAIN}/{schedule.LABEL}"


@pytest.fixture
def task(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setattr(schedule, "ROOT", root)
    monkeypatch.setattr(schedule, "RETRY_ATTEMPTS", 3)
    monkeypatch.setattr(schedule.time, "sleep", Mock())
    monkeypatch.setattr(schedule, "system_timezone", lambda: schedule.TIMEZONE)
    target = tmp_path / "LaunchAgents" / f"{schedule.LABEL}.plist"
    definition = {
        "Label": schedule.LABEL,
        "WorkingDirectory": str(root),
        "ProgramArguments": [
            str(root / ".venv/bin/python"),
            str(root / "scripts/artex_monitor.py"),
            "--ve",
            "/usr/local/bin/ve",
            "--lark-cli",
            "/usr/local/bin/lark-cli",
            "--recipient",
            schedule.DEFAULT_RECIPIENT_OPEN_ID,
        ],
        "StartCalendarInterval": {"Hour": 12, "Minute": 0},
        "RunAtLoad": False,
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
        output = f"{SERVICE} = {{\n\tpath = {target}\n\tstate = not running\n}}"
        return CompletedProcess(argv, returncode, stdout=output, stderr="")

    monkeypatch.setattr(schedule.subprocess, "run", run)
    return pending


def test_install_is_idempotent_and_does_not_run_job(task, monkeypatch):
    target, definition = task
    existing(target, definition)
    previous_mtime = target.stat().st_mtime_ns
    pending = mock_launch(monkeypatch, target, [(["print", SERVICE], 0)])
    schedule.install(definition, DOMAIN, SERVICE, target)
    assert not pending
    assert target.stat().st_mtime_ns == previous_mtime


def test_install_checks_timezone_before_any_mutation(task, monkeypatch):
    target, definition = task
    monkeypatch.setattr(schedule, "system_timezone", lambda: "America/New_York")
    run = Mock(side_effect=AssertionError("must not call launchctl"))
    monkeypatch.setattr(schedule.subprocess, "run", run)
    with pytest.raises(SystemExit, match="Asia/Shanghai"):
        schedule.install(definition, DOMAIN, SERVICE, target)
    assert not target.exists()
    run.assert_not_called()


@pytest.mark.parametrize("foreign", ["directory", "program", "label"])
def test_install_and_stop_preserve_foreign_tasks(task, monkeypatch, foreign):
    target, definition = task
    if foreign == "directory":
        definition["WorkingDirectory"] = "/another/project"
    elif foreign == "program":
        definition["ProgramArguments"][1] = "/another/script.py"
    else:
        definition["Label"] = "com.octopus.assistant.platform-services"
    existing(target, definition)
    run = Mock(side_effect=AssertionError("must not call launchctl"))
    monkeypatch.setattr(schedule.subprocess, "run", run)
    for action in (
        lambda: schedule.install(definition, DOMAIN, SERVICE, target),
        lambda: schedule.stop(SERVICE, target),
    ):
        with pytest.raises(SystemExit, match="其他项目或程序"):
            action()
    assert plistlib.loads(target.read_bytes()) == definition
    run.assert_not_called()


def test_install_retries_registration_and_sets_0600(task, monkeypatch):
    target, definition = task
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
    assert plistlib.loads(target.read_bytes()) == definition
    assert target.stat().st_mode & 0o777 == 0o600


def test_status_reports_noon_schedule_without_leaking_env(task, monkeypatch):
    target, definition = task
    existing(target, definition)
    output = (
        f"{SERVICE} = {{\n\tpath = {target}\n\tstate = not running\n\truns = 1\n"
        "\tlast exit code = 0\n\tenvironment = {\n\t\tSECRET_TOKEN => private\n\t}\n}"
    )
    monkeypatch.setattr(
        schedule.subprocess,
        "run",
        lambda *a, **kw: CompletedProcess(a, 0, stdout=output, stderr="private"),
    )
    result = schedule.status(SERVICE, target)
    assert result["registered"] is True
    assert result["schedule"] == "daily 12:00 Asia/Shanghai"
    assert result["last_exit_code"] == 0
    assert result["next_scheduled_at"].endswith("T12:00:00+08:00")
    assert "private" not in json.dumps(result)
    assert "SECRET_TOKEN" not in json.dumps(result)


def test_definition_resolves_cli_paths_without_secrets(task):
    python = schedule.ROOT / ".venv/bin/python"
    script = schedule.ROOT / "scripts/artex_monitor.py"
    ve_bin = schedule.ROOT / "nvm-bin/ve"
    lark_target = schedule.ROOT / "nvm-lib/node_modules/@larksuite/cli/scripts/run.js"
    lark_bin = schedule.ROOT / "nvm-bin/lark-cli"
    for path in (python, script, ve_bin, lark_target):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        path.chmod(0o700)
    lark_bin.symlink_to(lark_target)

    definition = schedule.make_definition(
        ve_path=str(ve_bin),
        lark_cli_path=str(lark_bin),
        recipient_open_id=schedule.DEFAULT_RECIPIENT_OPEN_ID,
    )
    assert definition["Label"] == schedule.LABEL
    assert definition["StartCalendarInterval"] == {"Hour": 12, "Minute": 0}
    assert definition["RunAtLoad"] is False
    assert definition["ProcessType"] == "Standard"
    assert "KeepAlive" not in definition
    assert definition["StandardOutPath"].endswith("/.data/artex-monitor/schedule.stdout.log")
    assert str(lark_bin.absolute().parent) in definition["EnvironmentVariables"]["PATH"]
    assert "GRAFANA_SERVICE_ACCOUNT_TOKEN" not in definition["EnvironmentVariables"]
    assert definition["ProgramArguments"] == [
        str(python),
        str(script),
        "--ve",
        str(ve_bin.absolute()),
        "--lark-cli",
        str(lark_bin.absolute()),
        "--recipient",
        schedule.DEFAULT_RECIPIENT_OPEN_ID,
    ]

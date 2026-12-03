import fcntl
import json
import stat
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scripts import maintain_ve_session as maintenance
from scripts.maintain_ve_session import SessionProbe, failure_status, maintain, notify_tls_reauth, tls_result


def response(stdout="", stderr="", code=0):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=code)


def doctor(*, healthy=True, **changes):
    return response(json.dumps({
        "credentials": {"mode": "console-login", "provider": "console-login",
                        "present": True, "expires_at": "2026-10-21T12:00:00Z",
                        "refresh_required": False, "ak": "secret-ak", "sk": "secret-sk",
                        "token": "secret-token"},
        "checks": [{"name": "credentials_present", "ok": True},
                   {"name": "online_describe_projects", "ok": healthy,
                    "message": "ok" if healthy else "connection timed out"}],
        **changes,
    }), stderr="Warning: failed to refresh ve: refresh_token is invalid", code=0 if healthy else 1)


def test_native_session_expiry_does_not_skip_or_invalidate_tls():
    calls = []
    replies = iter([response("1.2.0"), doctor(), response(stderr="refresh_token is invalid", code=1)])

    def run(command, **kwargs):
        calls.append(command)
        assert "--profile" not in command
        assert kwargs["stdin"] == subprocess.DEVNULL
        assert kwargs["env"]["VE_CALLER_TYPE"] == "ai_agent"
        assert kwargs["env"]["VE_CALLER_NAME"] == "agy"
        assert kwargs["env"]["VE_SKILL_NAME"] == (
            "volcengine-tls" if "volclog" in command else "volcengine-cli")
        return next(replies)

    result = SessionProbe(runner=run).run()
    assert calls == [["ve", "version"], ["ve", "volclog", "--region", "cn-shanghai", "doctor", "--online"],
                     ["ve", "sts", "GetCallerIdentity", "--output", "off"]]
    assert result["ve"]["status"] == "reauth_required"
    assert result["tls"]["status"] == "healthy"
    assert "secret" not in json.dumps(result)


def test_tls_network_failure_is_not_misclassified_by_native_refresh_warning():
    assert tls_result(doctor(healthy=False))["status"] == "network_error"


@pytest.mark.parametrize("message,status", [
    ("refresh_token is invalid", "reauth_required"),
    ("invalid_grant", "reauth_required"),
    ("ExpiredToken", "reauth_required"),
    ("no active session", "reauth_required"),
    ("no refresh token available", "reauth_required"),
    ("failed to refresh session token: request timed out", "network_error"),
    ("AccessDenied", "permission_denied"),
    ("credentials not found", "reauth_required"),
    ("unexpected response secret=opaque", "check_failed"),
])
def test_failures_are_classified_without_returning_response(message, status):
    assert failure_status(message) == status


def test_tls_requires_online_check_not_just_exit_zero():
    for value in [doctor(checks=[]), response("{}"), response("[]"), response("not json")]:
        assert tls_result(value)["status"] == "check_failed"


def test_tls_missing_credentials_and_refused_grant_need_user_intervention():
    assert tls_result(doctor(credentials={"present": False}))["status"] == "reauth_required"
    assert tls_result(doctor(checks=[{"name": "online_describe_projects", "ok": False,
                                     "message": "refresh_token is invalid"}]))["status"] == "reauth_required"


@pytest.mark.parametrize("detail,status", [
    ("kind=reauth_required description=console login expired; run: volclog login", "reauth_required"),
    ("Console Login refresh failed; run: volclog login", "reauth_required"),
    ("ReauthRequired", "reauth_required"),
    ("Console Login refresh failed", "check_failed"),
    ("Console Login refresh failed: status=503; run: volclog login", "network_error"),
    ("Console Login refresh failed: context deadline exceeded; run: volclog login", "network_error"),
    ("Console Login refresh failed: status=403; run: volclog login", "permission_denied"),
    ("status=401", "reauth_required"),
    ("status=403", "permission_denied"),
])
def test_real_doctor_failure_details(detail, status):
    data = doctor(checks=[{"name": "credentials_present", "ok": True},
                          {"name": "online_describe_projects", "ok": False, "detail": detail}])
    assert tls_result(data)["status"] == status


def test_doctor_never_forwards_unvalidated_auth_metadata():
    data = tls_result(doctor(credentials={"present": True, "provider": "secret-provider",
                                         "mode": "secret-mode", "expires_at": "secret-expiry",
                                         "refresh_required": "secret-flag", "token": "secret-token"}))
    assert data == {"status": "healthy"}


@pytest.mark.parametrize("version", ["1.1.10", "", "garbage", "1.2.0-rc1"])
def test_unsupported_versions_do_not_start_api_calls(version):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return response(version)

    assert SessionProbe(runner=run).run()["ve"]["status"] == "cli_version_unsupported"
    assert calls == [["ve", "version"]]


@pytest.mark.parametrize("timeout_command,ve_status,tls_status", [
    ("sts", "network_error", "healthy"), ("volclog", "healthy", "network_error"),
])
def test_each_probe_runs_when_the_other_times_out(timeout_command, ve_status, tls_status):
    def run(command, **kwargs):
        if command[1] == timeout_command:
            raise subprocess.TimeoutExpired(command, kwargs["timeout"], stderr="secret")
        if command[1] == "version":
            return response("1.2.0")
        return doctor() if command[1] == "volclog" else response()

    result = SessionProbe(runner=run).run()
    assert result["ve"]["status"] == ve_status
    assert result["tls"]["status"] == tls_status
    assert "secret" not in json.dumps(result)


def test_version_cached_only_for_unchanged_executable_across_checks(tmp_path):
    executable = tmp_path / "ve"
    commands = []

    def run(command, **kwargs):
        commands.append(command[1])
        if command[1] == "version":
            return response(executable.read_text())
        return doctor() if command[1] == "volclog" else response()

    probe = SessionProbe(binary=str(executable), runner=run)
    for version in ("1.2.0", "1.2.1"):
        target = tmp_path / version
        target.write_text(version)
        target.chmod(0o700)
        executable.unlink(missing_ok=True)
        executable.symlink_to(target)
        for _ in range(2):
            assert probe.run()["cli_version"] == version
    assert commands == ["version", "volclog", "sts", "volclog", "sts"] * 2

    assert SessionProbe(binary=str(executable), runner=run).run()["cli_version"] == "1.2.1"
    assert commands[-3:] == ["version", "volclog", "sts"]


def test_local_version_timeout_retries_on_next_heartbeat(tmp_path):
    executable = tmp_path / "ve"
    executable.touch(mode=0o700)
    run = Mock(side_effect=[subprocess.TimeoutExpired("ve version", 10),
                            response("1.2.0"), doctor(), response(), doctor(), response()])
    probe = SessionProbe(binary=str(executable), runner=run)
    assert probe.run() == {"ve": {"status": "cli_version_timeout"}, "tls": {"status": "cli_version_timeout"}}
    assert probe.run()["tls"]["status"] == "healthy" and probe.run()["tls"]["status"] == "healthy"
    assert [call.args[0][1] for call in run.call_args_list] == [
        "version", "version", "volclog", "sts", "volclog", "sts",
    ]


def test_all_subprocess_timeouts_fit_within_one_interval(monkeypatch, tmp_path):
    run = Mock(side_effect=[
        response("1.2.0"), doctor(credentials={"present": False}), response(), response(),
    ])
    monkeypatch.setattr(subprocess, "run", run)
    result = maintain(state_dir=tmp_path)
    assert result["tls_reauth_notification_submitted"]
    timeouts = [call.kwargs["timeout"] for call in run.call_args_list]
    assert timeouts == [10, 20, 10, 5]
    assert sum(timeouts) < result["interval_seconds"]


def test_state_preserves_last_success_and_saves_no_credentials(tmp_path):
    probe = SimpleNamespace(run=lambda: {"ve": {"status": "healthy"}, "tls": {"status": "healthy"}})
    first = maintain(state_dir=tmp_path, probe=probe)
    assert first["interval_seconds"] == 50
    assert first["status"] == "healthy"
    assert first["reauth_required"] is False
    probe.run = lambda: {"ve": {"status": "reauth_required"}, "tls": tls_result(doctor())}
    second = maintain(state_dir=tmp_path, probe=probe)
    assert second["status"] == "attention_required"
    assert second["reauth_required"] is True
    assert second["last_ve_success_at"] == first["last_ve_success_at"]
    text = (tmp_path / "last-run.json").read_text()
    assert "secret" not in text
    assert json.loads(text) == second
    assert stat.S_IMODE((tmp_path / "last-run.json").stat().st_mode) == 0o600


def test_tls_reauth_reminds_once_until_online_recovery(tmp_path):
    notify = Mock(return_value=True)
    for tls_status, submitted, count in [
        ("healthy", False, 0), ("permission_denied", False, 0),
        ("reauth_required", True, 1), ("network_error", True, 1),
        ("reauth_required", True, 1), ("healthy", False, 1), ("reauth_required", True, 2),
    ]:
        probe = SimpleNamespace(run=lambda: {
            "ve": {"status": "reauth_required"}, "tls": {"status": tls_status},
        })
        state = maintain(state_dir=tmp_path, probe=probe, notify=notify)
        assert state["tls_reauth_notification_submitted"] is submitted
        assert notify.call_count == count


def test_tls_notification_retries_after_submission_failure(tmp_path):
    probe = SimpleNamespace(run=lambda: {"ve": {"status": "healthy"}, "tls": {"status": "reauth_required"}})
    notify = Mock(side_effect=[False, True])
    for expected in (False, True, True):
        state = maintain(state_dir=tmp_path, probe=probe, notify=notify)
        assert state["tls_reauth_notification_submitted"] is expected
    assert notify.call_count == 2


@pytest.mark.parametrize("outcome,expected", [
    (response(), True), (response(code=1), False),
    (subprocess.TimeoutExpired("osascript", 5), False), (OSError(), False),
])
def test_notification_uses_local_actionable_prompt_and_reports_submission(monkeypatch, outcome, expected):
    run = Mock(side_effect=outcome) if isinstance(outcome, Exception) else Mock(return_value=outcome)
    monkeypatch.setattr(subprocess, "run", run)
    assert notify_tls_reauth() is expected
    args, kwargs = run.call_args
    assert args[0][:2] == ["/usr/bin/osascript", "-e"]
    assert "display notification" in args[0][2] and "让 agy 发起 TLS 授权" in args[0][2]
    assert kwargs["timeout"] > 0 and kwargs["stdin"] == subprocess.DEVNULL


@pytest.mark.parametrize("durations,oversleep,expected", [
    ([20, 12], [0, 0], [0, 50, 100]),
    ([120, 12], [0, 0], [0, 150, 200]),
    ([50, 12], [0, 0], [0, 50, 100]),
    ([20, 12], [125, 0], [0, 175, 225]),
])
def test_heartbeat_start_times(monkeypatch, durations, oversleep, expected):
    now = 0
    starts = []
    probes = []
    durations = iter(durations)
    oversleep = iter(oversleep)

    def run_once(probe):
        nonlocal now
        probes.append(probe)
        starts.append(now)
        now += next(durations)

    def sleep(delay):
        nonlocal now
        assert delay >= 0
        now += delay + next(oversleep)

    monkeypatch.setattr(maintenance.time, "monotonic", lambda: now)
    monkeypatch.setattr(maintenance.time, "sleep", sleep)
    monkeypatch.setattr(maintenance, "run_once", run_once)
    with pytest.raises(StopIteration):
        maintenance.main(["--heartbeat"])
    assert starts == expected
    assert isinstance(probes[0], SessionProbe) and all(probe is probes[0] for probe in probes)


@pytest.mark.parametrize("status,code", [("healthy", 0), ("attention_required", 1)])
def test_default_command_runs_once_and_emits_state(monkeypatch, capsys, status, code):
    check = Mock(return_value={"status": status})
    monkeypatch.setattr(maintenance, "maintain", check)
    assert maintenance.main([]) == code
    check.assert_called_once_with(probe=None)
    assert json.loads(capsys.readouterr().out) == {"status": status}


def test_concurrent_job_does_not_probe_or_replace_last_result(tmp_path):
    (tmp_path / "last-run.json").write_text('{"status":"healthy"}')
    with (tmp_path / "job.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = maintain(state_dir=tmp_path, probe=SimpleNamespace(run=lambda: pytest.fail("locked")))
    assert result == {"status": "already_running"}
    assert (tmp_path / "last-run.json").read_text() == '{"status":"healthy"}'

"""Manage the daily 12:00 Asia/Shanghai security & pay-service callback scan LaunchAgent on this Mac."""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parents[1]
LABEL = "com.octopus.assistant.artex-monitor"
TIMEZONE = "Asia/Shanghai"
LOCALTIME = Path("/etc/localtime")
DEFAULT_RECIPIENT_OPEN_ID = "ou_b89c9e16a3f9fb0ebd6509ab701af391"
OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]{1,128}$")
SCHEDULE = {"Hour": 12, "Minute": 0}
RETRY_ATTEMPTS = 40
RETRY_INTERVAL_SECONDS = 0.25


def system_timezone() -> str:
    resolved = str(LOCALTIME.resolve())
    marker = "/zoneinfo/"
    return resolved.split(marker, 1)[1] if marker in resolved else "unknown"


def require_timezone() -> None:
    if system_timezone() != TIMEZONE:
        raise SystemExit("本机系统时区必须为 Asia/Shanghai，定时任务未修改。")


def launch_state(service: str) -> dict:
    result = subprocess.run(
        ["launchctl", "print", service], capture_output=True, text=True
    )
    state: dict = {"registered": result.returncode == 0}
    if result.returncode:
        return state
    # Only top-level fields are relevant. Never expose launchd's environment.
    for line in result.stdout.splitlines():
        if not line.startswith("\t") or line.startswith("\t\t"):
            continue
        key, separator, value = line.strip().partition(" = ")
        if separator and key in {"path", "state"}:
            state[key] = value
        elif separator and key in {"pid", "runs", "last exit code"}:
            try:
                state[key.replace(" ", "_")] = int(value)
            except ValueError:
                pass
    return state


def owned_configuration(target: Path) -> dict | None:
    if target.is_symlink():
        raise SystemExit("同名任务配置是符号链接，未修改。")
    if not target.exists():
        return None
    try:
        definition = plistlib.loads(target.read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException):
        raise SystemExit("已有同名任务配置无法识别，未修改。") from None
    expected_script = str(ROOT / "scripts" / "artex_monitor.py")
    args = definition.get("ProgramArguments", []) if isinstance(definition, dict) else []
    if (
        not isinstance(definition, dict)
        or definition.get("Label") != LABEL
        or definition.get("WorkingDirectory") != str(ROOT)
        or not isinstance(args, list)
        or len(args) < 2
        or args[1] != expected_script
    ):
        raise SystemExit("已有同名任务属于其他项目或程序，未修改。")
    return definition


def check_registration(state: dict, previous: dict | None, target: Path) -> None:
    if state["registered"] and (
        previous is None or state.get("path") != str(target)
    ):
        raise SystemExit("同名任务已注册但没有可核验的项目配置，未修改。")


def wait_for_removal(service: str) -> None:
    for attempt in range(RETRY_ATTEMPTS):
        if not launch_state(service)["registered"]:
            return
        if attempt + 1 < RETRY_ATTEMPTS:
            time.sleep(RETRY_INTERVAL_SECONDS)
    raise SystemExit("旧任务尚未退出，配置未覆盖；请稍后重试。")


def write_configuration(target: Path, definition: dict) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(plistlib.dumps(definition))
        temporary.chmod(0o600)
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def install(definition: dict, domain: str, service: str, target: Path) -> None:
    require_timezone()
    previous = owned_configuration(target)
    state = launch_state(service)
    check_registration(state, previous, target)
    if state["registered"] and previous == definition:
        return
    if state["registered"]:
        subprocess.run(["launchctl", "bootout", service], capture_output=True)
        wait_for_removal(service)
    write_configuration(target, definition)
    for attempt in range(RETRY_ATTEMPTS):
        result = subprocess.run(
            ["launchctl", "bootstrap", domain, str(target)], capture_output=True
        )
        if not result.returncode:
            return
        if attempt + 1 < RETRY_ATTEMPTS:
            time.sleep(RETRY_INTERVAL_SECONDS)
    raise SystemExit("配置已保存，但任务注册失败；请检查 macOS 登录会话。")


def stop(service: str, target: Path) -> None:
    previous = owned_configuration(target)
    state = launch_state(service)
    check_registration(state, previous, target)
    if state["registered"]:
        subprocess.run(["launchctl", "bootout", service], capture_output=True)
        wait_for_removal(service)
    target.unlink(missing_ok=True)


def status(service: str, target: Path) -> dict:
    state = launch_state(service)
    try:
        definition = owned_configuration(target)
        check_registration(state, definition, target)
        owned = definition is not None
    except SystemExit:
        definition, owned = None, False
    timezone = system_timezone()
    schedule = (definition or {}).get("StartCalendarInterval")
    expected_schedule = schedule == SCHEDULE
    next_run = None
    if state["registered"] and owned and expected_schedule and timezone == TIMEZONE:
        now = datetime.now(ZoneInfo(TIMEZONE))
        upcoming = now.replace(hour=SCHEDULE["Hour"], minute=SCHEDULE["Minute"], second=0, microsecond=0)
        if upcoming <= now:
            upcoming += timedelta(days=1)
        next_run = upcoming.isoformat()
    return {
        "label": LABEL,
        "registered": state["registered"],
        "owned_configuration": owned,
        "system_timezone": timezone,
        "schedule": "daily 12:00 Asia/Shanghai" if expected_schedule else None,
        "next_scheduled_at": next_run,
        **{key: state[key] for key in ("state", "pid", "runs", "last_exit_code") if key in state},
    }


def _resolve_executable(explicit: str | None, name: str) -> Path:
    candidate = Path(explicit).expanduser() if explicit else (Path(found) if (found := shutil.which(name)) else None)
    if candidate is None or not candidate.is_file() or not os.access(candidate, os.X_OK):
        raise SystemExit(f"未找到可执行的 {name}，定时任务未安装。")
    return candidate.absolute()


def _build_launchd_path(*executables: Path) -> str:
    entries: list[str] = []
    for exe in executables:
        for parent in (str(exe.parent), str(exe.resolve().parent)):
            if parent and parent not in entries:
                entries.append(parent)
    node_path = shutil.which("node")
    if node_path:
        node_dir = str(Path(node_path).absolute().parent)
        if node_dir not in entries:
            entries.append(node_dir)
    for default_dir in (
        str(Path.home() / ".local" / "bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ):
        if default_dir not in entries:
            entries.append(default_dir)
    return ":".join(entries)


def make_definition(
    *,
    ve_path: str | None = None,
    lark_cli_path: str | None = None,
    recipient_open_id: str = DEFAULT_RECIPIENT_OPEN_ID,
) -> dict:
    if not OPEN_ID_RE.fullmatch(recipient_open_id):
        raise SystemExit("飞书收件人 open_id 格式无效，定时任务未安装。")
    python = ROOT / ".venv" / "bin" / "python"
    script = ROOT / "scripts" / "artex_monitor.py"
    if not python.is_file() or not os.access(python, os.X_OK) or not script.is_file():
        raise SystemExit("缺少项目 Python 环境或 ARTEX 扫描脚本，定时任务未安装。")
    ve_bin = _resolve_executable(ve_path, "ve")
    lark_bin = _resolve_executable(lark_cli_path, "lark-cli")
    runtime = ROOT / ".data" / "artex-monitor"
    runtime.mkdir(parents=True, exist_ok=True)
    return {
        "Label": LABEL,
        "ProgramArguments": [
            str(python),
            str(script),
            "--ve",
            str(ve_bin),
            "--lark-cli",
            str(lark_bin),
            "--recipient",
            recipient_open_id,
        ],
        "WorkingDirectory": str(ROOT),
        "EnvironmentVariables": {
            "PYTHONUNBUFFERED": "1",
            "PATH": _build_launchd_path(ve_bin, lark_bin),
        },
        "StartCalendarInterval": dict(SCHEDULE),
        "RunAtLoad": False,
        "ProcessType": "Standard",
        "StandardOutPath": str(runtime / "schedule.stdout.log"),
        "StandardErrorPath": str(runtime / "schedule.stderr.log"),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["install", "status", "stop"])
    parser.add_argument("--ve", help="指定 ve 可执行文件路径")
    parser.add_argument("--lark-cli", help="指定 lark-cli 可执行文件路径")
    parser.add_argument("--recipient", default=DEFAULT_RECIPIENT_OPEN_ID, help="飞书接收人 open_id")
    args = parser.parse_args(argv)
    if sys.platform != "darwin":
        raise SystemExit("此脚本仅管理 macOS 当前用户 LaunchAgent。")
    domain = f"gui/{os.getuid()}"
    service = f"{domain}/{LABEL}"
    target = Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"
    if args.action == "status":
        print(json.dumps(status(service, target), ensure_ascii=False))
        return
    if args.action == "stop":
        stop(service, target)
        print(json.dumps({"label": LABEL, "status": "stopped"}, ensure_ascii=False))
        return
    require_timezone()
    definition = make_definition(
        ve_path=args.ve,
        lark_cli_path=args.lark_cli,
        recipient_open_id=args.recipient,
    )
    install(definition, domain, service, target)
    print(json.dumps(status(service, target), ensure_ascii=False))


if __name__ == "__main__":
    main()

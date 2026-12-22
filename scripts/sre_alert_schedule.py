"""Manage the persistent 【PRO】SRE 告警 monitor LaunchAgent on this Mac."""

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
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
LABEL = "com.octopus.assistant.sre-alert-monitor"
DEFAULT_CHAT_ID = "oc_f1b0face2a3826cec0af304c95f9bd8b"
DEFAULT_RECIPIENT_OPEN_ID = "ou_b89c9e16a3f9fb0ebd6509ab701af391"
DEFAULT_WIKI_PARENT = "https://atrenew.feishu.cn/wiki/FFOTwSKGOi1X6ckl4qmctojrnFe"
DEFAULT_POLL_INTERVAL = 30
DEFAULT_DIAGNOSIS_TIMEOUT = 420
DEFAULT_AGY_EFFORT = "medium"
DEFAULT_RERE_DIR = Path.home() / "Projects" / "rere"

OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]{1,128}$")
CHAT_ID_RE = re.compile(r"^oc_[A-Za-z0-9_-]{1,128}$")
NO_PROXY_SAFE_RE = re.compile(r"^[A-Za-z0-9.*,:/_-]+$")
PROXY_URL_KEYS = (
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
)
NO_PROXY_KEYS = ("no_proxy", "NO_PROXY")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

RETRY_ATTEMPTS = 40
RETRY_INTERVAL_SECONDS = 0.25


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
    expected_script = str(ROOT / "scripts" / "sre_alert_monitor.py")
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


def restart(domain: str, service: str, target: Path) -> None:
    previous = owned_configuration(target)
    if previous is None:
        raise SystemExit("尚未安装 SRE 告警监听任务，请先执行 install。")
    state = launch_state(service)
    check_registration(state, previous, target)
    if state["registered"]:
        result = subprocess.run(["launchctl", "kickstart", "-k", service], capture_output=True)
        if result.returncode == 0:
            return
    install(previous, domain, service, target)


def _read_monitor_state() -> dict | None:
    state_path = ROOT / ".data" / "sre-alert-monitor" / "state.json"
    if not state_path.is_file():
        return None
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    processed = raw.get("processed_messages")
    return {
        "initialized": bool(raw.get("initialized")),
        "chat_id": raw.get("chat_id"),
        "last_message_position": raw.get("last_message_position"),
        "last_poll_at": raw.get("last_poll_at"),
        "last_analyzed_at": raw.get("last_analyzed_at"),
        "consecutive_poll_failures": raw.get("consecutive_poll_failures", 0),
        "last_poll_error": raw.get("last_poll_error"),
        "owned_apps_count": raw.get("owned_apps_count"),
        "processed_count": len(processed) if isinstance(processed, dict) else 0,
        "last_tool_issues": raw.get("last_tool_issues") if isinstance(raw.get("last_tool_issues"), list) else [],
    }


def status(service: str, target: Path) -> dict:
    state = launch_state(service)
    try:
        definition = owned_configuration(target)
        check_registration(state, definition, target)
        owned = definition is not None
    except SystemExit:
        definition, owned = None, False
    is_daemon = bool(definition and definition.get("KeepAlive") is True and definition.get("RunAtLoad") is True)
    result: dict = {
        "label": LABEL,
        "registered": state["registered"],
        "owned_configuration": owned,
        "mode": "persistent daemon" if is_daemon else None,
        **{key: state[key] for key in ("state", "pid", "runs", "last_exit_code") if key in state},
    }
    monitor_state = _read_monitor_state()
    if monitor_state is not None:
        result["monitor_state"] = monitor_state
    return result


def _resolve_executable(explicit: str | None, name: str, *, required: bool = True) -> Path | None:
    candidate = Path(explicit).expanduser() if explicit else (Path(found) if (found := shutil.which(name)) else None)
    if candidate is None or not candidate.is_file() or not os.access(candidate, os.X_OK):
        if required:
            raise SystemExit(f"未找到可执行的 {name}，常驻任务未安装。")
        return None
    return candidate.absolute()


def _build_launchd_path(*executables: Path | None) -> str:
    entries: list[str] = []
    for exe in executables:
        if exe is None:
            continue
        for parent in (str(exe.parent), str(exe.resolve().parent)):
            if parent and parent not in entries:
                entries.append(parent)
    for helper in ("node", "aliyun", "glab", "ve"):
        found = shutil.which(helper)
        if found:
            helper_dir = str(Path(found).absolute().parent)
            if helper_dir not in entries:
                entries.append(helper_dir)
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


INTRANET_NO_PROXY_HOSTS = ("localhost", "127.0.0.1", ".aihuishou.com")


def _merge_no_proxy(existing: str) -> str:
    entries: list[str] = []
    for raw in existing.split(","):
        item = raw.strip()
        if item and item not in entries:
            entries.append(item)
    for host in INTRANET_NO_PROXY_HOSTS:
        if host not in entries:
            entries.append(host)
    return ",".join(entries)


def safe_loopback_proxy_env(environ: dict[str, str] | None = None) -> dict[str, str]:
    """Copy only credential-free loopback proxy settings for launchd background runs."""
    source = os.environ if environ is None else environ
    copied: dict[str, str] = {}
    has_proxy_url = False
    for key in PROXY_URL_KEYS:
        raw = (source.get(key) or "").strip()
        if not raw or "@" in raw:
            continue
        parsed = urlparse(raw)
        if parsed.scheme not in {"http", "https", "socks5", "socks5h"}:
            continue
        if parsed.username or parsed.password:
            continue
        if parsed.hostname not in LOOPBACK_HOSTS or not parsed.port:
            continue
        copied[key] = raw
        has_proxy_url = True
    for key in NO_PROXY_KEYS:
        raw = (source.get(key) or "").strip()
        if raw and NO_PROXY_SAFE_RE.fullmatch(raw):
            copied[key] = _merge_no_proxy(raw) if has_proxy_url else raw
    if has_proxy_url and not any(k in copied for k in NO_PROXY_KEYS):
        copied["no_proxy"] = ",".join(INTRANET_NO_PROXY_HOSTS)
    return copied


def make_definition(
    *,
    chat_id: str = DEFAULT_CHAT_ID,
    recipient_open_id: str = DEFAULT_RECIPIENT_OPEN_ID,
    wiki_parent: str = DEFAULT_WIKI_PARENT,
    poll_interval: int = DEFAULT_POLL_INTERVAL,
    diagnosis_timeout: int = DEFAULT_DIAGNOSIS_TIMEOUT,
    effort: str = DEFAULT_AGY_EFFORT,
    rere_dir: str | None = None,
    lark_cli_path: str | None = None,
    cockpit_path: str | None = None,
    agy_path: str | None = None,
    ve_path: str | None = None,
    aliyun_path: str | None = None,
    glab_path: str | None = None,
    include_proxy_env: bool = True,
    proxy_environ: dict[str, str] | None = None,
) -> dict:
    if not CHAT_ID_RE.fullmatch(chat_id):
        raise SystemExit("飞书群聊 chat_id 格式无效，常驻任务未安装。")
    if not OPEN_ID_RE.fullmatch(recipient_open_id):
        raise SystemExit("飞书收件人 open_id 格式无效，常驻任务未安装。")
    if poll_interval < 5:
        raise SystemExit("轮询间隔不能小于 5 秒，常驻任务未安装。")

    python = ROOT / ".venv" / "bin" / "python"
    script = ROOT / "scripts" / "sre_alert_monitor.py"
    if not python.is_file() or not os.access(python, os.X_OK) or not script.is_file():
        raise SystemExit("缺少项目 Python 环境或 SRE 告警监听脚本，常驻任务未安装。")

    lark_bin = _resolve_executable(lark_cli_path, "lark-cli", required=True)
    cockpit_bin = _resolve_executable(cockpit_path, "cockpit", required=True)
    agy_bin = _resolve_executable(agy_path, "agy", required=True)
    ve_bin = _resolve_executable(ve_path, "ve", required=False)
    aliyun_bin = _resolve_executable(aliyun_path, "aliyun", required=False)
    glab_bin = _resolve_executable(glab_path, "glab", required=False)

    assert lark_bin is not None and cockpit_bin is not None and agy_bin is not None
    rere_path = Path(rere_dir).expanduser().absolute() if rere_dir else DEFAULT_RERE_DIR

    runtime = ROOT / ".data" / "sre-alert-monitor"
    runtime.mkdir(parents=True, exist_ok=True)

    program_args = [
        str(python),
        str(script),
        "--daemon",
        "--chat-id",
        chat_id,
        "--recipient",
        recipient_open_id,
        "--wiki-parent",
        wiki_parent,
        "--poll-interval",
        str(poll_interval),
        "--diagnosis-timeout",
        str(diagnosis_timeout),
        "--effort",
        effort,
        "--rere-dir",
        str(rere_path),
        "--lark-cli",
        str(lark_bin),
        "--cockpit",
        str(cockpit_bin),
        "--agy",
        str(agy_bin),
    ]
    if ve_bin is not None:
        program_args.extend(["--ve", str(ve_bin)])
    if aliyun_bin is not None:
        program_args.extend(["--aliyun", str(aliyun_bin)])
    if glab_bin is not None:
        program_args.extend(["--glab", str(glab_bin)])

    env_vars: dict[str, str] = {
        "PYTHONUNBUFFERED": "1",
        "PATH": _build_launchd_path(lark_bin, cockpit_bin, agy_bin, ve_bin, aliyun_bin, glab_bin),
    }
    if include_proxy_env:
        env_vars.update(safe_loopback_proxy_env(proxy_environ))

    return {
        "Label": LABEL,
        "ProgramArguments": program_args,
        "WorkingDirectory": str(ROOT),
        "EnvironmentVariables": env_vars,
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 15,
        "ProcessType": "Background",
        "StandardOutPath": str(runtime / "daemon.stdout.log"),
        "StandardErrorPath": str(runtime / "daemon.stderr.log"),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["install", "status", "stop", "restart"])
    parser.add_argument("--chat-id", default=DEFAULT_CHAT_ID, help="飞书监听群 chat_id")
    parser.add_argument("--recipient", default=DEFAULT_RECIPIENT_OPEN_ID, help="飞书私聊收件人 open_id")
    parser.add_argument("--wiki-parent", default=DEFAULT_WIKI_PARENT, help="归档飞书文档的知识库父节点 URL 或 token")
    parser.add_argument("--poll-interval", type=int, default=DEFAULT_POLL_INTERVAL, help="轮询间隔（秒）")
    parser.add_argument("--diagnosis-timeout", type=int, default=DEFAULT_DIAGNOSIS_TIMEOUT, help="单次诊断超时（秒）")
    parser.add_argument("--effort", default=DEFAULT_AGY_EFFORT, choices=["low", "medium", "high", "xhigh", "max"])
    parser.add_argument("--rere-dir", help="本地业务代码根目录")
    parser.add_argument("--lark-cli", help="指定 lark-cli 可执行文件路径")
    parser.add_argument("--cockpit", help="指定 cockpit 可执行文件路径")
    parser.add_argument("--agy", help="指定 agy 可执行文件路径")
    parser.add_argument("--ve", help="指定 ve 可执行文件路径")
    parser.add_argument("--aliyun", help="指定 aliyun 可执行文件路径")
    parser.add_argument("--glab", help="指定 glab 可执行文件路径")
    parser.add_argument("--no-proxy-env", action="store_true", help="不复制本机 loopback 代理环境变量到 plist")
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
    if args.action == "restart":
        restart(domain, service, target)
        print(json.dumps(status(service, target), ensure_ascii=False))
        return

    definition = make_definition(
        chat_id=args.chat_id,
        recipient_open_id=args.recipient,
        wiki_parent=args.wiki_parent,
        poll_interval=args.poll_interval,
        diagnosis_timeout=args.diagnosis_timeout,
        effort=args.effort,
        rere_dir=args.rere_dir,
        lark_cli_path=args.lark_cli,
        cockpit_path=args.cockpit,
        agy_path=args.agy,
        ve_path=args.ve,
        aliyun_path=args.aliyun,
        glab_path=args.glab,
        include_proxy_env=not args.no_proxy_env,
    )
    install(definition, domain, service, target)
    print(json.dumps(status(service, target), ensure_ascii=False))


if __name__ == "__main__":
    main()

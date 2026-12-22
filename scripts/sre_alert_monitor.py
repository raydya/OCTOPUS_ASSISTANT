"""Listen to the 【PRO】SRE 告警 Feishu group, filter owned apps via cockpit, and run read-only root-cause & mitigation analysis."""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

import httpx

ROOT = Path(__file__).resolve().parents[1]
TIMEZONE = ZoneInfo("Asia/Shanghai")

DEFAULT_CHAT_ID = "oc_f1b0face2a3826cec0af304c95f9bd8b"
DEFAULT_CHAT_NAME = "【PRO】SRE 告警"
DEFAULT_ALERT_BOT_APP_ID = "cli_a33429f8ed3cd00e"
DEFAULT_ALERT_BOT_NAME = "技术工程平台"
DEFAULT_RECIPIENT_OPEN_ID = "ou_b89c9e16a3f9fb0ebd6509ab701af391"
DEFAULT_WIKI_PARENT_URL = "https://atrenew.feishu.cn/wiki/FFOTwSKGOi1X6ckl4qmctojrnFe"
DEFAULT_WIKI_PARENT_NODE_TOKEN = "FFOTwSKGOi1X6ckl4qmctojrnFe"
DEFAULT_RERE_DIR = Path.home() / "Projects" / "rere"
DEFAULT_MCP_CONFIG = Path.home() / ".gemini" / "config" / "mcp_config.json"
DEFAULT_VE_PROFILE = "default"
DEFAULT_ALIYUN_PROFILE = "company-cli-user"
DEFAULT_ALIYUN_REGION = "cn-hangzhou"
DEFAULT_ALIYUN_DMS_TID = "2359"
DEFAULT_GITLAB_HOST = "code.aihuishou.com"
TLS_ACCESS_TOPIC_ID = "ba3aa770-1d4f-449c-85e2-b6524ee1fe2f"
TLS_INFO_TOPIC_ID = "7c3b7392-0b54-4258-b218-1a8c222f9221"
TLS_WARN_TOPIC_ID = "edb54b65-4529-46c4-8b5d-cb03da9c84a5"
TLS_ERROR_TOPIC_ID = "0995873f-2cd2-4aae-b5f7-353e4b227436"
PROMETHEUS_DATASOURCE_UID = "fftmr3orskum8a"
CLOUDMONITOR_DATASOURCE_UID = "0gMr-BdVk"
TIDB_PROMETHEUS_DATASOURCE_UID = "Zu2SWmvSz"
ISTIO_GATEWAY_SH_UID = "dfxosjify1og0e"
ISTIO_GATEWAY_BJ_UID = "afz77qtgxm48wb"
DEFAULT_ROCKETMQ_INSTANCE_ID = "MQ_INST_1750351075052908_E13FCQxx"
DEFAULT_PROD_CLUSTER = "prod-jd-cloud"
DEFAULT_PROD_NAMESPACE = "java-service"
INTRANET_NO_PROXY_HOSTS = ("localhost", "127.0.0.1", ".aihuishou.com", ".volces.com")
PROXY_ENV_KEYS = ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")
CRANE_ALERT_ID_RE = re.compile(r"/alert/(\d+)")

RUNTIME_DIR = ROOT / ".data" / "sre-alert-monitor"
STATE_FILE = RUNTIME_DIR / "state.json"
OWNED_APPS_CACHE_FILE = RUNTIME_DIR / "owned_apps_cache.json"
ARCHIVE_DIR = ROOT / "tmp" / "sre-alerts"

DEFAULT_POLL_INTERVAL_SECONDS = 30
DEFAULT_PAGE_SIZE = 15
DEFAULT_MAX_CATCHUP_PAGES = 10
DEFAULT_OWNED_APPS_TTL_SECONDS = 1800
DEFAULT_MISS_REFRESH_MIN_AGE_SECONDS = 300
DEFAULT_DIAGNOSIS_TIMEOUT_SECONDS = 420
DEFAULT_AGY_EFFORT = "medium"
DEFAULT_CONSECUTIVE_FAILURE_ALERT_THRESHOLD = 10
DEFAULT_FAILURE_ALERT_COOLDOWN_SECONDS = 6 * 3600
DEFAULT_OWNERSHIP_ALERT_COOLDOWN_SECONDS = 1800
DEFAULT_TOOL_PROBE_TIMEOUT_SECONDS = 15.0
MAX_PROCESSED_HISTORY = 500
MAX_FEISHU_MARKDOWN_CHARS = 12000

OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]{1,128}$")
CHAT_ID_RE = re.compile(r"^oc_[A-Za-z0-9_-]{1,128}$")
WIKI_URL_TOKEN_RE = re.compile(r"/wiki/([A-Za-z0-9_-]{8,128})")
WIKI_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
DATE_PREFIX_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
FILE_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\(file://[^)]+\)")
XML_TAG_IN_MD_RE = re.compile(r"<(?=[A-Za-z/!])")
CARD_RE = re.compile(r'<card\s+title="([^"]+)">(.*?)</card>', re.DOTALL)
TAG_RE = re.compile(r"「([^」]+)」")
DETAIL_URL_RE = re.compile(r"https://crane\.aihuishou\.com/dev/alert/\S+")
APP_SPLIT_RE = re.compile(r"[,，;；\s]+")
TEAM_SPLIT_RE = re.compile(r"[,，;；]+")
BOLD_WRAP_RE = re.compile(r"^\*{2}(.*)\*{2}$", re.DOTALL)
SECRET_REDACT_RE = re.compile(r"(?i)(token|secret|bearer|password|api[_-]?key)\s*[:=]?\s*\S+")
TOOL_ISSUES_MARKER_RE = re.compile(r"<!--\s*TOOL_ISSUES_JSON:\s*(\[.*?\])\s*-->", re.DOTALL)

RESOURCE_FIELD_KEYS = (
    "服务",
    "MySQL",
    "Redis",
    "OMS",
    "Kafka",
    "MQ",
    "ES",
    "Elasticsearch",
    "MongoDB",
    "ClickHouse",
    "OceanBase",
    "TiDB",
    "DTS",
    "主机",
    "节点",
    "集群",
    "域名",
    "实例",
)
STANDARD_META_KEYS = {"时间", "编号", "负责团队", "相关应用", "等级", "实例名称"}


class MonitorError(RuntimeError):
    """Base error with safe, credential-free messages."""


class PollError(MonitorError):
    """Failed to fetch messages from Feishu."""


class OwnershipError(MonitorError):
    """Failed to resolve owned applications from cockpit."""

    def __init__(self, message: str, *, kind: str = "other", fix: str | None = None):
        super().__init__(message)
        self.kind = kind
        self.fix = fix


class DeliveryError(MonitorError):
    """Failed to deliver Feishu direct message."""

    def __init__(self, message: str, *, uncertain: bool = False):
        super().__init__(message)
        self.uncertain = uncertain


class WikiPublishError(MonitorError):
    """Failed to publish analysis report to Feishu Wiki."""


@dataclass(frozen=True)
class AlertCard:
    message_id: str
    message_position: int | None
    thread_id: str | None
    create_time: str
    update_time: str | None
    message_app_link: str | None
    sender_id: str
    sender_name: str
    title: str
    tags: list[str]
    is_duplicate_tag: bool
    alert_code: str
    alert_time: str
    severity: str
    teams: list[str]
    related_apps: list[str]
    service_name: str | None
    instance_name: str | None
    resource_type: str | None
    resource_target: str | None
    metric_label: str | None
    metric_value: str | None
    fields: dict[str, str]
    summary: str
    detail_url: str | None
    timeline: list[str]
    is_recovered: bool
    candidate_apps: list[str]
    app_source: str
    raw_content: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class ToolStatus:
    tool: str
    ok: bool
    tier: str = "core"
    reason: str | None = None
    fix: str | None = None
    source: str = "preflight"
    duration_seconds: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class WikiDocResult:
    ok: bool
    title: str
    year: str
    url: str | None = None
    document_id: str | None = None
    node_token: str | None = None
    year_node_token: str | None = None
    year_created: bool = False
    dry_run: bool = False
    error: str | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass(frozen=True)
class DiagnosisResult:
    ok: bool
    markdown: str
    conversation_id: str | None = None
    duration_seconds: float | None = None
    num_turns: int | None = None
    error: str | None = None
    engine: str = "agy"
    runtime_tool_issues: list[ToolStatus] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclass
class OwnedAppsSnapshot:
    apps: dict[str, dict[str, Any]] = field(default_factory=dict)
    refreshed_at: float = 0.0
    source: str = "empty"


def _now_iso() -> str:
    return datetime.now(TIMEZONE).isoformat(timespec="seconds")


def _sanitize_error_line(text: str, limit: int = 160) -> str:
    line = next(
        (
            raw.strip()
            for raw in (text or "").splitlines()
            if raw.strip() and not raw.strip().startswith("[lark-cli] [WARN]")
        ),
        "",
    )
    return SECRET_REDACT_RE.sub(r"\1=<redacted>", line)[:limit]


def _parse_json_envelope(text: str) -> Any:
    raw = (text or "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        pass
    for opener in ("{", "["):
        idx = raw.find(opener)
        if idx >= 0:
            try:
                return json.loads(raw[idx:])
            except ValueError:
                continue
    return None


def _merge_no_proxy(existing: str | None) -> str:
    entries: list[str] = []
    for raw in (existing or "").split(","):
        item = raw.strip()
        if item and item not in entries:
            entries.append(item)
    for host in INTRANET_NO_PROXY_HOSTS:
        if host not in entries:
            entries.append(host)
    return ",".join(entries)


def _classify_cockpit_error(raw_text: str, *, returncode: int = 0) -> tuple[str, str, str]:
    """Classify cockpit CLI failure text into (kind, human_reason, suggested_fix)."""
    detail = _sanitize_error_line(raw_text, 160)
    lower = raw_text.lower()
    auth_markers = (
        "401",
        "403",
        "unauthorized",
        "unauthenticated",
        "forbidden",
        "invalid token",
        "token expired",
        "access_token",
        "read config file",
        "not logged in",
        "authentication",
        "permission denied",
    )
    network_markers = (
        "dial tcp",
        "proxyconnect",
        "no such host",
        "connection refused",
        "i/o timeout",
        "context deadline exceeded",
        "client.timeout",
        "tls handshake",
        "network is unreachable",
        "connection reset",
        "no route to host",
        "temporary failure in name resolution",
        "lookup crane-api",
        ": eof",
        "unexpected eof",
    )
    if any(m in lower for m in auth_markers):
        reason = f"Crane 认证或权限异常（{detail}）" if detail else "Crane 认证已失效或无权限"
        return "auth", reason, "执行 cockpit auth <ACCESS_TOKEN> 重新认证 Crane"
    if any(m in lower for m in network_markers):
        reason = f"无法连接 Crane 内网接口（{detail}）" if detail else "无法连接 Crane 内网接口"
        return "network", reason, "确认本机已接入公司内网/VPN 且网络畅通"
    if "http 4" in lower or "http 5" in lower or "status code" in lower:
        reason = f"Crane 接口返回异常（{detail}）" if detail else "Crane 接口返回异常"
        return "api", reason, "稍后重试或执行 cockpit cluster list 核验 Crane 状态"
    if returncode != 0:
        reason = f"退出码 {returncode}" + (f"（{detail}）" if detail else "")
        return "api", reason, "运行 cockpit cluster list 核验 Crane 连接，必要时执行 cockpit auth <ACCESS_TOKEN>"
    if detail:
        return (
            "unexpected",
            f"返回非预期内容（{detail}）",
            "运行 cockpit cluster list 核验 Crane 连接，必要时执行 cockpit auth <ACCESS_TOKEN>",
        )
    return (
        "unexpected",
        "返回空响应",
        "运行 cockpit cluster list 核验 Crane 连接，必要时执行 cockpit auth <ACCESS_TOKEN>",
    )


def _parse_cockpit_json(
    proc: subprocess.CompletedProcess[str],
    *,
    expected: type = list,
) -> tuple[Any | None, str | None, str | None, str | None]:
    """Parse JSON from cockpit stdout while catching exit-0 plain-text/network/auth errors."""
    parsed = _parse_json_envelope(proc.stdout)
    if proc.returncode != 0:
        if isinstance(parsed, dict):
            msg = str(parsed.get("message") or parsed.get("resultMessage") or parsed.get("error") or "").strip()
            if msg:
                kind, reason, fix = _classify_cockpit_error(msg, returncode=proc.returncode)
                return None, kind, reason, fix
        kind, reason, fix = _classify_cockpit_error(f"{proc.stderr}\n{proc.stdout}", returncode=proc.returncode)
        return None, kind, reason, fix

    if isinstance(parsed, dict) and expected is list:
        msg = str(parsed.get("message") or parsed.get("resultMessage") or parsed.get("error") or "").strip()
        if msg:
            kind, reason, fix = _classify_cockpit_error(msg, returncode=0)
            return None, kind, reason, fix

    if isinstance(parsed, expected):
        if expected is dict and parsed and not any(k in parsed for k in ("id", "name", "status", "data")):
            msg = str(parsed.get("message") or parsed.get("resultMessage") or parsed.get("error") or "").strip()
            if msg:
                kind, reason, fix = _classify_cockpit_error(msg, returncode=0)
                return None, kind, reason, fix
        return parsed, None, None, None

    kind, reason, fix = _classify_cockpit_error(f"{proc.stderr}\n{proc.stdout}", returncode=proc.returncode)
    return None, kind, reason, fix


def _subprocess_env(
    extra_bins: list[str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    env = os.environ.copy()
    path_entries: list[str] = []
    for candidate in extra_bins or []:
        if candidate and "/" in candidate:
            raw_path = Path(candidate).expanduser()
            for parent in (str(raw_path.parent), str(raw_path.resolve().parent)):
                if parent and parent not in path_entries:
                    path_entries.append(parent)
    for default_dir in (
        str(Path.home() / ".local" / "bin"),
        "/opt/homebrew/bin",
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
    ):
        if default_dir not in path_entries:
            path_entries.append(default_dir)
    existing = env.get("PATH", "")
    if existing:
        for entry in existing.split(":"):
            if entry and entry not in path_entries:
                path_entries.append(entry)
    env["PATH"] = ":".join(path_entries)
    if any((env.get(k) or "").strip() for k in PROXY_ENV_KEYS):
        merged_no_proxy = _merge_no_proxy(env.get("no_proxy") or env.get("NO_PROXY"))
        env["no_proxy"] = merged_no_proxy
        env["NO_PROXY"] = merged_no_proxy
    if extra_env:
        env.update(extra_env)
    return env


def _atomic_write_text(target: Path, content: str, *, mode: int = 0o600) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=target.parent, delete=False
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
        tmp_path.chmod(mode)
        tmp_path.replace(target)
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


def _strip_bold(text: str) -> str:
    cleaned = text.strip()
    if cleaned == "****":
        return ""
    match = BOLD_WRAP_RE.fullmatch(cleaned)
    if match:
        return match.group(1).strip()
    return cleaned


def _clean_value(value: str) -> str:
    cleaned = _strip_bold(value).strip()
    if cleaned.lower() in {"", "-", "null", "none", "n/a"}:
        return ""
    return cleaned


def _parse_int(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return None


def _split_apps(raw_value: str) -> list[str]:
    cleaned = _clean_value(raw_value)
    if not cleaned:
        return []
    seen: set[str] = set()
    apps: list[str] = []
    for item in APP_SPLIT_RE.split(cleaned):
        candidate = item.strip()
        if not candidate or candidate in {"-", "****"} or candidate in seen:
            continue
        seen.add(candidate)
        apps.append(candidate)
    return apps


def _split_teams(raw_value: str) -> list[str]:
    cleaned = _clean_value(raw_value)
    if not cleaned:
        return []
    return [item.strip() for item in TEAM_SPLIT_RE.split(cleaned) if item.strip()]


def _parse_header_fields(header_block: str) -> tuple[list[str], dict[str, str]]:
    tags: list[str] = []
    fields: dict[str, str] = {}
    lines = [line.strip() for line in header_block.replace("\r\n", "\n").splitlines()]
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if not line:
            idx += 1
            continue
        if line.startswith("「") and "」" in line:
            tags.extend(TAG_RE.findall(line))
            idx += 1
            continue
        if line == "****":
            # Empty column placeholder in Feishu two-column alert card layout.
            idx += 1
            continue
        label = line
        idx += 1
        while idx < len(lines) and not lines[idx]:
            idx += 1
        if idx >= len(lines):
            break
        raw_val = lines[idx]
        idx += 1
        fields[label] = _clean_value(raw_val)
    return tags, fields


def _parse_timeline(section: str) -> tuple[list[str], bool]:
    entries: list[str] = []
    recovered = False
    for raw_line in section.replace("\r\n", "\n").splitlines():
        cleaned = _strip_bold(raw_line)
        if not cleaned:
            continue
        normalized = re.sub(r"\s{2,}", " ", cleaned)
        entries.append(normalized)
        if "触发" in normalized:
            recovered = False
        elif "恢复" in normalized:
            recovered = True
    return entries, recovered


def parse_alert_card(
    message: dict[str, Any],
    *,
    alert_bot_app_id: str = DEFAULT_ALERT_BOT_APP_ID,
    alert_bot_name: str = DEFAULT_ALERT_BOT_NAME,
) -> AlertCard | None:
    """Parse a Feishu message into an AlertCard if and only if it is a real SRE alert card."""
    if not isinstance(message, dict) or message.get("deleted"):
        return None
    if message.get("msg_type") != "interactive":
        return None
    sender = message.get("sender")
    if not isinstance(sender, dict):
        return None
    sender_id = str(sender.get("id") or "").strip()
    sender_name = str(sender.get("name") or "").strip()
    sender_type = str(sender.get("sender_type") or "").strip()
    if sender_type != "app":
        return None
    if sender_id != alert_bot_app_id and sender_name != alert_bot_name:
        return None

    content = str(message.get("content") or "")
    card_match = CARD_RE.search(content)
    if not card_match:
        return None

    title = card_match.group(1).strip()
    body = card_match.group(2).replace("\r\n", "\n").strip()
    sections = [part.strip() for part in re.split(r"\n-{3,}\n", body)]
    if not sections:
        return None

    tags, fields = _parse_header_fields(sections[0])
    alert_code = fields.get("编号", "")
    alert_time = fields.get("时间", "")
    severity = fields.get("等级", "")
    has_alert_field = any(key in fields for key in ("相关应用", "服务", "等级", "时间"))
    if not alert_code or not has_alert_field:
        # Filters out non-alert platform cards such as "Fatal告警反馈提醒".
        return None

    summary = sections[1].strip() if len(sections) >= 2 else ""
    detail_match = DETAIL_URL_RE.search(body)
    detail_url = detail_match.group(0).rstrip(")") if detail_match else None

    timeline: list[str] = []
    is_recovered = False
    if len(sections) >= 3:
        tail = sections[-1]
        if any(token in tail for token in ("触发", "恢复", "跟进", "反馈")):
            timeline, is_recovered = _parse_timeline(tail)

    related_apps = _split_apps(fields.get("相关应用", ""))
    service_name = fields.get("服务") or None
    instance_name = fields.get("实例名称") or None
    teams = _split_teams(fields.get("负责团队", ""))

    if related_apps:
        candidate_apps = related_apps
        app_source = "related_apps"
    elif service_name:
        candidate_apps = [service_name]
        app_source = "service_fallback"
    else:
        candidate_apps = []
        app_source = "none"

    resource_type: str | None = None
    resource_target: str | None = None
    for key in RESOURCE_FIELD_KEYS:
        if fields.get(key):
            resource_type = key
            resource_target = fields[key]
            break

    metric_label: str | None = None
    metric_value: str | None = None
    for key, val in fields.items():
        if key == resource_type or key in STANDARD_META_KEYS or not val:
            continue
        metric_label = key
        metric_value = val
        break

    return AlertCard(
        message_id=str(message.get("message_id") or "").strip(),
        message_position=_parse_int(message.get("message_position")),
        thread_id=(str(message.get("thread_id")).strip() if message.get("thread_id") else None),
        create_time=str(message.get("create_time") or "").strip(),
        update_time=(str(message.get("update_time")).strip() if message.get("update_time") else None),
        message_app_link=(
            str(message.get("message_app_link")).strip() if message.get("message_app_link") else None
        ),
        sender_id=sender_id,
        sender_name=sender_name,
        title=title,
        tags=tags,
        is_duplicate_tag="重复告警" in tags,
        alert_code=alert_code,
        alert_time=alert_time or str(message.get("create_time") or "").strip(),
        severity=severity or "Unknown",
        teams=teams,
        related_apps=related_apps,
        service_name=service_name,
        instance_name=instance_name,
        resource_type=resource_type,
        resource_target=resource_target,
        metric_label=metric_label,
        metric_value=metric_value,
        fields=fields,
        summary=summary,
        detail_url=detail_url,
        timeline=timeline,
        is_recovered=is_recovered,
        candidate_apps=candidate_apps,
        app_source=app_source,
        raw_content=content,
    )


class LarkGroupReader:
    """Read messages from a Feishu group chat via local `lark-cli` using user identity."""

    def __init__(
        self,
        *,
        lark_cli_binary: str = "lark-cli",
        chat_id: str = DEFAULT_CHAT_ID,
        timeout_seconds: float = 30.0,
    ):
        if not CHAT_ID_RE.fullmatch(chat_id):
            raise ValueError("飞书群聊 chat_id 格式无效")
        self.lark_cli_binary = lark_cli_binary
        self.chat_id = chat_id
        self.timeout_seconds = timeout_seconds

    def list_messages(
        self,
        *,
        page_size: int = DEFAULT_PAGE_SIZE,
        page_token: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None, bool]:
        cmd = [
            self.lark_cli_binary,
            "im",
            "+chat-messages-list",
            "--as",
            "user",
            "--chat-id",
            self.chat_id,
            "--order",
            "desc",
            "--page-size",
            str(page_size),
            "--no-reactions",
            "--format",
            "json",
        ]
        if page_token:
            cmd.extend(["--page-token", page_token])

        extra_env = {
            "LARK_CLI_NO_PROXY_WARN": "1",
            "LARKSUITE_CLI_NO_UPDATE_NOTIFIER": "1",
            "LARKSUITE_CLI_NO_SKILLS_NOTIFIER": "1",
        }
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.lark_cli_binary], extra_env),
            )
        except FileNotFoundError:
            raise PollError("未找到 lark-cli 可执行文件") from None
        except subprocess.TimeoutExpired:
            raise PollError("拉取飞书群消息超时") from None
        except OSError:
            raise PollError("执行 lark-cli 拉取群消息失败") from None

        payload = _parse_json_envelope(proc.stdout) or _parse_json_envelope(proc.stderr)
        if proc.returncode != 0 or not isinstance(payload, dict) or payload.get("ok") is not True:
            err = payload.get("error") if isinstance(payload, dict) else None
            detail = ""
            if isinstance(err, dict):
                parts = [str(err.get(k)) for k in ("type", "code", "message") if err.get(k)]
                detail = " / ".join(parts)
            if not detail:
                safe = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
                detail = f"exit={proc.returncode}" + (f": {safe}" if safe else "")
            raise PollError(f"拉取飞书群消息失败（{detail}）")

        data = payload.get("data")
        if not isinstance(data, dict):
            raise PollError("飞书群消息返回结构异常")
        messages = data.get("messages")
        if not isinstance(messages, list):
            raise PollError("飞书群消息列表缺失")
        next_token = data.get("page_token")
        has_more = bool(data.get("has_more"))
        return [m for m in messages if isinstance(m, dict)], (str(next_token) if next_token else None), has_more

    def fetch_new_messages(
        self,
        *,
        after_position: int,
        seen_message_ids: set[str],
        page_size: int = DEFAULT_PAGE_SIZE,
        max_pages: int = DEFAULT_MAX_CATCHUP_PAGES,
    ) -> list[dict[str, Any]]:
        """Fetch messages strictly newer than `after_position`, returned oldest-first."""
        collected: list[dict[str, Any]] = []
        page_token: str | None = None
        for _ in range(max_pages):
            batch, next_token, has_more = self.list_messages(
                page_size=page_size,
                page_token=page_token,
            )
            if not batch:
                break
            reached_watermark = False
            for msg in batch:
                pos = _parse_int(msg.get("message_position"))
                mid = str(msg.get("message_id") or "").strip()
                if pos is not None:
                    if pos <= after_position:
                        reached_watermark = True
                        break
                elif mid and mid in seen_message_ids:
                    reached_watermark = True
                    break
                collected.append(msg)
            if reached_watermark or not has_more or not next_token:
                break
            page_token = next_token

        # Sort ascending by message_position so older alerts are analyzed first.
        collected.sort(
            key=lambda m: (_parse_int(m.get("message_position")) or 0, str(m.get("create_time") or ""))
        )
        return collected


class CockpitOwnershipResolver:
    """Resolve whether candidate apps are maintained by the current cockpit user."""

    def __init__(
        self,
        *,
        cockpit_binary: str = "cockpit",
        cache_path: Path = OWNED_APPS_CACHE_FILE,
        ttl_seconds: float = DEFAULT_OWNED_APPS_TTL_SECONDS,
        miss_refresh_min_age_seconds: float = DEFAULT_MISS_REFRESH_MIN_AGE_SECONDS,
        timeout_seconds: float = 30.0,
    ):
        self.cockpit_binary = cockpit_binary
        self.cache_path = cache_path
        self.ttl_seconds = ttl_seconds
        self.miss_refresh_min_age_seconds = miss_refresh_min_age_seconds
        self.timeout_seconds = timeout_seconds
        self._snapshot = self._load_disk_cache()
        self.last_error: str | None = None
        self.last_error_kind: str | None = None
        self.last_error_fix: str | None = None

    @property
    def cached_count(self) -> int:
        return len(self._snapshot.apps)

    def _load_disk_cache(self) -> OwnedAppsSnapshot:
        if not self.cache_path.is_file():
            return OwnedAppsSnapshot()
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return OwnedAppsSnapshot()
        if not isinstance(data, dict) or not isinstance(data.get("apps"), dict):
            return OwnedAppsSnapshot()
        refreshed_at = float(data.get("refreshed_at") or 0.0)
        return OwnedAppsSnapshot(apps=data["apps"], refreshed_at=refreshed_at, source="disk_cache")

    def _save_disk_cache(self, snapshot: OwnedAppsSnapshot) -> None:
        payload = {
            "refreshed_at": snapshot.refreshed_at,
            "refreshed_at_iso": _now_iso(),
            "count": len(snapshot.apps),
            "apps": snapshot.apps,
        }
        _atomic_write_text(
            self.cache_path,
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )

    def _fetch_from_cockpit(self) -> dict[str, dict[str, Any]]:
        cmd = [self.cockpit_binary, "app", "list", "--no-color", "-o", "json"]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.cockpit_binary]),
            )
        except FileNotFoundError:
            raise OwnershipError("未找到 cockpit 可执行文件", kind="api", fix="确认 /opt/homebrew/bin/cockpit 已安装") from None
        except subprocess.TimeoutExpired:
            raise OwnershipError("cockpit app list 查询超时", kind="network", fix="确认本机已接入公司内网/VPN 且网络畅通") from None
        except OSError:
            raise OwnershipError("执行 cockpit app list 失败", kind="api", fix="确认 cockpit 可执行文件权限正常") from None

        parsed, err_kind, err_reason, err_fix = _parse_cockpit_json(proc, expected=list)
        if err_reason is not None or not isinstance(parsed, list):
            raise OwnershipError(
                f"cockpit app list 失败：{err_reason or '返回非数组 JSON'}",
                kind=err_kind or "unexpected",
                fix=err_fix,
            )

        apps: dict[str, dict[str, Any]] = {}
        for item in parsed:
            if not isinstance(item, dict):
                continue
            name = str(item.get("Name") or item.get("name") or "").strip()
            if not name:
                continue
            apps[name] = {
                "name": name,
                "team": str(item.get("Team") or item.get("team") or "").strip(),
                "type": str(item.get("Type") or item.get("type") or "").strip(),
                "maintainers": str(item.get("Maintainers") or item.get("maintainers") or "").strip(),
                "developers": str(item.get("Developers") or item.get("developers") or "").strip(),
            }
        return apps

    def ensure_loaded(self, *, force: bool = False) -> OwnedAppsSnapshot:
        now = time.time()
        age = now - self._snapshot.refreshed_at if self._snapshot.refreshed_at > 0 else float("inf")
        if not force and self._snapshot.apps and age < self.ttl_seconds:
            return self._snapshot
        try:
            apps = self._fetch_from_cockpit()
        except OwnershipError as exc:
            self.last_error = str(exc)
            self.last_error_kind = exc.kind
            self.last_error_fix = exc.fix
            if self._snapshot.apps:
                return self._snapshot
            raise
        self.last_error = None
        self.last_error_kind = None
        self.last_error_fix = None
        self._snapshot = OwnedAppsSnapshot(apps=apps, refreshed_at=now, source="cockpit")
        self._save_disk_cache(self._snapshot)
        return self._snapshot

    def match_owned_apps(self, candidate_apps: list[str]) -> list[dict[str, Any]]:
        if not candidate_apps:
            return []
        snapshot = self.ensure_loaded(force=False)
        matched = [snapshot.apps[app] for app in candidate_apps if app in snapshot.apps]
        unmatched = [app for app in candidate_apps if app not in snapshot.apps]
        if unmatched:
            age = time.time() - snapshot.refreshed_at if snapshot.refreshed_at > 0 else float("inf")
            if age >= self.miss_refresh_min_age_seconds:
                try:
                    snapshot = self.ensure_loaded(force=True)
                    matched = [snapshot.apps[app] for app in candidate_apps if app in snapshot.apps]
                except OwnershipError:
                    pass
        return matched


def find_local_repos(app_names: list[str], rere_dir: Path = DEFAULT_RERE_DIR) -> dict[str, str]:
    """Locate matching local source directories under ~/Projects/rere."""
    found: dict[str, str] = {}
    try:
        if not rere_dir.is_dir():
            return found
        entries = {p.name.lower(): p for p in rere_dir.iterdir() if p.is_dir()}
    except OSError:
        return found
    for app in app_names:
        lower = app.lower()
        if lower in entries:
            found[app] = str(entries[lower])
            continue
        for suffix in ("-service", "-api-service", "-task"):
            if lower.endswith(suffix):
                trimmed = lower[: -len(suffix)]
                if trimmed in entries:
                    found[app] = str(entries[trimmed])
                    break
                prefixed = f"opt-{trimmed}"
                if prefixed in entries:
                    found[app] = str(entries[prefixed])
                    break
    return found


def _load_grafana_credentials(mcp_config_path: Path = DEFAULT_MCP_CONFIG) -> tuple[str | None, str | None, str | None]:
    url = (os.environ.get("GRAFANA_URL") or "").strip()
    token = (os.environ.get("GRAFANA_SERVICE_ACCOUNT_TOKEN") or "").strip()
    if url and token:
        return url.rstrip("/"), token, None
    try:
        has_config = mcp_config_path.is_file()
    except OSError:
        return None, None, "无法访问本地 Grafana MCP 配置文件"
    if has_config:
        try:
            config = json.loads(mcp_config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None, None, "本地 Grafana MCP 配置文件无法解析"
        grafana_env = config.get("mcpServers", {}).get("grafana", {}).get("env", {})
        if isinstance(grafana_env, dict):
            url = url or str(grafana_env.get("GRAFANA_URL") or "").strip()
            token = token or str(grafana_env.get("GRAFANA_SERVICE_ACCOUNT_TOKEN") or "").strip()
    if not url or not token:
        return None, None, "缺少 Grafana 地址或 Service Account Token 配置"
    return url.rstrip("/"), token, None


class ToolHealthProber:
    """Fast, strictly read-only preflight probe for all diagnostic tools."""

    def __init__(
        self,
        *,
        cockpit_binary: str = "cockpit",
        ve_binary: str = "ve",
        aliyun_binary: str = "aliyun",
        glab_binary: str = "glab",
        agy_binary: str = "agy",
        lark_cli_binary: str | None = None,
        wiki_parent_node_token: str | None = None,
        rere_dir: Path = DEFAULT_RERE_DIR,
        mcp_config_path: Path = DEFAULT_MCP_CONFIG,
        timeout_seconds: float = DEFAULT_TOOL_PROBE_TIMEOUT_SECONDS,
        http_client: httpx.Client | None = None,
    ):
        self.cockpit_binary = cockpit_binary
        self.ve_binary = ve_binary
        self.aliyun_binary = aliyun_binary
        self.glab_binary = glab_binary
        self.agy_binary = agy_binary
        self.lark_cli_binary = lark_cli_binary
        self.wiki_parent_node_token = (
            normalize_wiki_node_token(wiki_parent_node_token) if wiki_parent_node_token else None
        )
        self.rere_dir = rere_dir
        self.mcp_config_path = mcp_config_path
        self.timeout_seconds = timeout_seconds
        self.http_client = http_client

    def _check_executable(self, binary: str) -> str | None:
        if "/" in binary:
            candidate = Path(binary).expanduser()
            try:
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return str(candidate)
            except OSError:
                return None
            return None
        return shutil.which(binary)

    def probe_cockpit(self) -> ToolStatus:
        name = "Cockpit (Crane)"
        default_fix = "确认内网/VPN 连通，并执行 cockpit cluster list 核验（认证失效时执行 cockpit auth <ACCESS_TOKEN>）"
        started = time.monotonic()
        try:
            proc = subprocess.run(
                [self.cockpit_binary, "cluster", "list", "--no-color", "-o", "json"],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.cockpit_binary]),
            )
        except FileNotFoundError:
            return ToolStatus(name, False, "core", "未找到 cockpit 可执行文件", default_fix, duration_seconds=round(time.monotonic() - started, 2))
        except subprocess.TimeoutExpired:
            return ToolStatus(
                name,
                False,
                "core",
                "cockpit 查询超时（可能未连公司内网/VPN）",
                "确认本机已接入公司内网/VPN 且网络畅通",
                duration_seconds=round(time.monotonic() - started, 2),
            )
        except OSError:
            return ToolStatus(name, False, "core", "执行 cockpit 失败", default_fix, duration_seconds=round(time.monotonic() - started, 2))

        dur = round(time.monotonic() - started, 2)
        parsed, _err_kind, err_reason, err_fix = _parse_cockpit_json(proc, expected=list)
        if err_reason is not None or not isinstance(parsed, list):
            return ToolStatus(name, False, "core", err_reason or "返回非预期 JSON 结构", err_fix or default_fix, duration_seconds=dur)
        return ToolStatus(name, True, "core", duration_seconds=dur)

    def probe_tls(self) -> ToolStatus:
        name = "TLS 日志 (ve volclog)"
        fix = "检查网络与火山引擎 AK/SK 凭证（ve volclog --profile default）"
        started = time.monotonic()
        now_ms = int(time.time() * 1000)
        payload = json.dumps(
            {
                "TopicId": TLS_ERROR_TOPIC_ID,
                "Query": "* | select count(*) as cnt limit 1",
                "StartTime": now_ms - 60_000,
                "EndTime": now_ms,
            },
            ensure_ascii=False,
        )
        try:
            proc = subprocess.run(
                [
                    self.ve_binary,
                    "volclog",
                    "--profile",
                    DEFAULT_VE_PROFILE,
                    "tool",
                    "exec",
                    "log.search",
                    "--input",
                    payload,
                ],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.ve_binary]),
            )
        except FileNotFoundError:
            return ToolStatus(name, False, "core", "未找到 ve 可执行文件", fix, duration_seconds=round(time.monotonic() - started, 2))
        except subprocess.TimeoutExpired:
            return ToolStatus(name, False, "core", "TLS 日志探测超时", fix, duration_seconds=round(time.monotonic() - started, 2))
        except OSError:
            return ToolStatus(name, False, "core", "执行 ve volclog 失败", fix, duration_seconds=round(time.monotonic() - started, 2))

        dur = round(time.monotonic() - started, 2)
        body = _parse_json_envelope(proc.stdout)
        if proc.returncode == 0 and isinstance(body, dict) and not body.get("error") and isinstance(body.get("data"), dict):
            return ToolStatus(name, True, "core", duration_seconds=dur)
        err = body.get("error") if isinstance(body, dict) else None
        if isinstance(err, dict):
            detail = " / ".join(str(err.get(k)) for k in ("code", "kind", "message") if err.get(k))
            reason = _sanitize_error_line(detail) or f"exit={proc.returncode}"
        else:
            detail = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
            reason = f"exit={proc.returncode}" + (f"（{detail}）" if detail else "")
        return ToolStatus(name, False, "core", reason, fix, duration_seconds=dur)

    def probe_grafana(self) -> ToolStatus:
        name = "Grafana (指标与网关日志)"
        fix = "检查 ~/.gemini/config/mcp_config.json 中 Grafana 地址、Service Account Token 及内网连通性"
        started = time.monotonic()
        url, token, cfg_error = _load_grafana_credentials(self.mcp_config_path)
        if cfg_error or not url or not token:
            return ToolStatus(name, False, "core", cfg_error or "缺少 Grafana 配置", fix, duration_seconds=round(time.monotonic() - started, 2))
        try:
            if self.http_client is not None:
                resp = self.http_client.get(
                    f"{url}/api/org",
                    headers={"Authorization": f"Bearer {token}"},
                    timeout=self.timeout_seconds,
                )
            else:
                host = (urlparse(url).hostname or "").lower()
                bypass_proxy = host.endswith(".aihuishou.com")
                with httpx.Client(
                    timeout=httpx.Timeout(self.timeout_seconds),
                    follow_redirects=False,
                    trust_env=not bypass_proxy,
                ) as client:
                    resp = client.get(f"{url}/api/org", headers={"Authorization": f"Bearer {token}"})
        except httpx.TimeoutException:
            return ToolStatus(name, False, "core", "Grafana 接口请求超时", fix, duration_seconds=round(time.monotonic() - started, 2))
        except httpx.HTTPError:
            return ToolStatus(name, False, "core", "无法连接 Grafana 服务", fix, duration_seconds=round(time.monotonic() - started, 2))

        dur = round(time.monotonic() - started, 2)
        if resp.status_code == 200:
            return ToolStatus(name, True, "core", duration_seconds=dur)
        if resp.status_code in {401, 403}:
            return ToolStatus(name, False, "core", f"HTTP {resp.status_code}（Token 无效、过期或权限不足）", fix, duration_seconds=dur)
        return ToolStatus(name, False, "core", f"HTTP {resp.status_code}", fix, duration_seconds=dur)

    def probe_aliyun_dms(self) -> ToolStatus:
        name = "阿里云 DMS (aliyun)"
        fix = f"重新登录阿里云 CLI profile（{DEFAULT_ALIYUN_PROFILE}）"
        started = time.monotonic()
        try:
            proc = subprocess.run(
                [
                    self.aliyun_binary,
                    "--profile",
                    DEFAULT_ALIYUN_PROFILE,
                    "--region",
                    DEFAULT_ALIYUN_REGION,
                    "dms-enterprise",
                    "search-database",
                    "--tid",
                    DEFAULT_ALIYUN_DMS_TID,
                    "--search-key",
                    "__probe__",
                    "--page-number",
                    "1",
                    "--page-size",
                    "1",
                ],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.aliyun_binary]),
            )
        except FileNotFoundError:
            return ToolStatus(name, False, "optional", "未找到 aliyun 可执行文件", fix, duration_seconds=round(time.monotonic() - started, 2))
        except subprocess.TimeoutExpired:
            return ToolStatus(name, False, "optional", "aliyun DMS 探测超时", fix, duration_seconds=round(time.monotonic() - started, 2))
        except OSError:
            return ToolStatus(name, False, "optional", "执行 aliyun CLI 失败", fix, duration_seconds=round(time.monotonic() - started, 2))

        dur = round(time.monotonic() - started, 2)
        parsed = _parse_json_envelope(proc.stderr) or _parse_json_envelope(proc.stdout)
        if proc.returncode == 0 and isinstance(parsed, dict) and not parsed.get("error_code") and not parsed.get("Code"):
            return ToolStatus(name, True, "optional", duration_seconds=dur)
        if isinstance(parsed, dict):
            code = str(parsed.get("error_code") or parsed.get("Code") or "").strip()
            msg = str(parsed.get("message") or parsed.get("Message") or "").strip()
            if code == "invalid_grant" or "refreshToken" in msg or "invalid_grant" in msg:
                reason = f"{DEFAULT_ALIYUN_PROFILE} 登录态已过期（invalid_grant）"
            else:
                reason = _sanitize_error_line(" / ".join(x for x in (code, msg) if x)) or f"exit={proc.returncode}"
        else:
            detail = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
            reason = f"exit={proc.returncode}" + (f"（{detail}）" if detail else "")
        return ToolStatus(name, False, "optional", reason, fix, duration_seconds=dur)

    def probe_glab(self) -> ToolStatus:
        name = f"GitLab (glab / {DEFAULT_GITLAB_HOST})"
        fix = f"执行 glab auth login --hostname {DEFAULT_GITLAB_HOST} 刷新登录态"
        started = time.monotonic()
        try:
            proc = subprocess.run(
                [self.glab_binary, "auth", "status", "--hostname", DEFAULT_GITLAB_HOST],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.glab_binary]),
            )
        except FileNotFoundError:
            return ToolStatus(name, False, "optional", "未找到 glab 可执行文件", fix, duration_seconds=round(time.monotonic() - started, 2))
        except subprocess.TimeoutExpired:
            return ToolStatus(name, False, "optional", "glab 登录态校验超时", fix, duration_seconds=round(time.monotonic() - started, 2))
        except OSError:
            return ToolStatus(name, False, "optional", "执行 glab 失败", fix, duration_seconds=round(time.monotonic() - started, 2))

        dur = round(time.monotonic() - started, 2)
        if proc.returncode == 0:
            return ToolStatus(name, True, "optional", duration_seconds=dur)
        detail = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
        return ToolStatus(name, False, "optional", detail or f"exit={proc.returncode}", fix, duration_seconds=dur)

    def probe_rere_dir(self) -> ToolStatus:
        name = "本地业务源码 (~/Projects/rere)"
        fix = f"确认 {self.rere_dir} 目录存在且当前用户有读取权限"
        try:
            ok = self.rere_dir.is_dir()
        except OSError:
            return ToolStatus(name, False, "optional", "无法读取本地源码目录（权限不足）", fix, duration_seconds=0.0)
        if ok:
            return ToolStatus(name, True, "optional", duration_seconds=0.0)
        return ToolStatus(name, False, "optional", "目录不存在", fix, duration_seconds=0.0)

    def probe_agy(self) -> ToolStatus:
        name = "深度诊断引擎 (agy)"
        fix = "确认 ~/.local/bin/agy 可执行且账号已登录（agy login）"
        if self._check_executable(self.agy_binary):
            return ToolStatus(name, True, "core", duration_seconds=0.0)
        return ToolStatus(name, False, "core", "未找到可执行的 agy", fix, duration_seconds=0.0)

    def probe_feishu_wiki(self) -> ToolStatus:
        name = "飞书知识库文档 (lark-cli wiki/docs)"
        fix = "检查 lark-cli user 登录态及目标知识库节点访问权限（lark-cli auth status）"
        started = time.monotonic()
        lark_bin = self.lark_cli_binary or "lark-cli"
        token = self.wiki_parent_node_token or DEFAULT_WIKI_PARENT_NODE_TOKEN
        extra_env = {
            "LARK_CLI_NO_PROXY_WARN": "1",
            "LARKSUITE_CLI_NO_UPDATE_NOTIFIER": "1",
            "LARKSUITE_CLI_NO_SKILLS_NOTIFIER": "1",
        }
        try:
            proc = subprocess.run(
                [
                    lark_bin,
                    "wiki",
                    "+node-get",
                    "--node-token",
                    token,
                    "--as",
                    "user",
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([lark_bin], extra_env),
            )
        except FileNotFoundError:
            return ToolStatus(name, False, "core", "未找到 lark-cli 可执行文件", fix, duration_seconds=round(time.monotonic() - started, 2))
        except subprocess.TimeoutExpired:
            return ToolStatus(name, False, "core", "飞书知识库探测超时", fix, duration_seconds=round(time.monotonic() - started, 2))
        except OSError:
            return ToolStatus(name, False, "core", "执行 lark-cli wiki 探测失败", fix, duration_seconds=round(time.monotonic() - started, 2))

        dur = round(time.monotonic() - started, 2)
        payload = _parse_json_envelope(proc.stdout) or _parse_json_envelope(proc.stderr)
        if proc.returncode == 0 and isinstance(payload, dict) and payload.get("ok") is True:
            data = payload.get("data")
            if isinstance(data, dict) and data.get("space_id"):
                return ToolStatus(name, True, "core", duration_seconds=dur)
        err = payload.get("error") if isinstance(payload, dict) else None
        if isinstance(err, dict):
            detail = " / ".join(str(err.get(k)) for k in ("type", "code", "message") if err.get(k))
            reason = _sanitize_error_line(detail) or f"exit={proc.returncode}"
        else:
            detail = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
            reason = f"exit={proc.returncode}" + (f"（{detail}）" if detail else "")
        return ToolStatus(name, False, "core", reason, fix, duration_seconds=dur)

    def probe_all(self) -> list[ToolStatus]:
        probes: list[Any] = [
            self.probe_cockpit,
            self.probe_tls,
            self.probe_grafana,
            self.probe_agy,
            self.probe_aliyun_dms,
            self.probe_glab,
            self.probe_rere_dir,
        ]
        if self.wiki_parent_node_token:
            probes.append(self.probe_feishu_wiki)
        with ThreadPoolExecutor(max_workers=len(probes)) as pool:
            futures = [pool.submit(fn) for fn in probes]
            return [fut.result() for fut in futures]


def extract_runtime_tool_issues(markdown: str) -> tuple[str, list[ToolStatus]]:
    """Extract and strip machine-readable runtime tool issues marker from agy markdown."""
    issues: list[ToolStatus] = []

    def _collect(match: re.Match[str]) -> str:
        raw_json = match.group(1)
        try:
            parsed = json.loads(raw_json)
        except ValueError:
            return ""
        if isinstance(parsed, list):
            for item in parsed:
                if not isinstance(item, dict):
                    continue
                tool = _sanitize_error_line(str(item.get("tool") or "").strip(), 80)
                reason = _sanitize_error_line(str(item.get("reason") or "").strip(), 160)
                fix = _sanitize_error_line(str(item.get("fix") or "").strip(), 160) or None
                tier = str(item.get("tier") or "core").strip().lower()
                if tier not in {"core", "optional"}:
                    tier = "core"
                if tool and reason:
                    issues.append(
                        ToolStatus(
                            tool=tool,
                            ok=False,
                            tier=tier,
                            reason=reason,
                            fix=fix,
                            source="runtime",
                        )
                    )
        return ""

    cleaned = TOOL_ISSUES_MARKER_RE.sub(_collect, markdown or "").strip()
    return cleaned, issues


def _canonical_tool_key(tool_name: str) -> str:
    lower = tool_name.lower()
    if "aliyun" in lower or "dms" in lower:
        return "aliyun_dms"
    if "cockpit" in lower or "crane" in lower:
        return "cockpit"
    if "volclog" in lower or "tls" in lower:
        return "tls"
    if "grafana" in lower or "prometheus" in lower:
        return "grafana"
    if "glab" in lower or "gitlab" in lower:
        return "gitlab"
    if "apollo" in lower:
        return "apollo"
    if "wiki" in lower or "知识库" in lower:
        return "feishu_wiki"
    if "rere" in lower or "本地" in lower and "源码" in lower:
        return "rere_dir"
    if "agy" in lower:
        return "agy"
    norm = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", lower)
    return norm or lower


def merge_tool_issues(*groups: list[ToolStatus]) -> list[ToolStatus]:
    """Merge and deduplicate failed ToolStatus entries by canonical tool identity."""
    by_key: dict[str, ToolStatus] = {}
    for group in groups:
        for item in group:
            if item.ok:
                continue
            key = _canonical_tool_key(item.tool)
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = item
                continue
            # Prefer runtime alert-specific reason & highest tier while keeping clean display name from preflight.
            merged_tier = "core" if (existing.tier == "core" or item.tier == "core") else "optional"
            preferred_tool = existing.tool if existing.source == "preflight" else item.tool
            preferred_reason = (
                item.reason
                if (item.source == "runtime" and item.reason and len(item.reason) > len(existing.reason or ""))
                else (existing.reason or item.reason)
            )
            preferred_fix = existing.fix or item.fix
            by_key[key] = ToolStatus(
                tool=preferred_tool,
                ok=False,
                tier=merged_tier,
                reason=preferred_reason,
                fix=preferred_fix,
                source=f"{existing.source}+{item.source}" if existing.source != item.source else existing.source,
                duration_seconds=existing.duration_seconds if existing.duration_seconds is not None else item.duration_seconds,
            )
    merged = list(by_key.values())
    merged.sort(key=lambda item: (0 if item.tier == "core" else 1, item.tool))
    return merged


def _parse_cst_datetime(text: str) -> datetime | None:
    raw = (text or "").strip()
    if not raw:
        return None
    for pattern, fmt in (
        (r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})", "%Y-%m-%d %H:%M:%S"),
        (r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})", "%Y-%m-%d %H:%M"),
    ):
        match = re.search(pattern, raw)
        if match:
            try:
                return datetime.strptime(match.group(1), fmt).replace(tzinfo=TIMEZONE)
            except ValueError:
                continue
    return None


def _fmt_num(val: float) -> str:
    if abs(val) >= 1000 or val == int(val):
        return f"{val:.0f}"
    if abs(val) >= 10:
        return f"{val:.1f}"
    return f"{val:.2f}"


def _fmt_ts_hm(ts_sec: float) -> str:
    return datetime.fromtimestamp(ts_sec, tz=TIMEZONE).strftime("%m-%d %H:%M")


def _safe_prom_val(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "", (value or "").strip())


def _mysql_base_alias(instance_name: str) -> str:
    cleaned = _safe_prom_val(instance_name)
    if not cleaned:
        return ""
    return re.sub(r"(_for_bi|_ro\d*|_slave\d*|_readonly\d*)$", "", cleaned) or cleaned


def _extract_crane_alert_id(detail_url: str | None) -> str | None:
    if not detail_url:
        return None
    match = CRANE_ALERT_ID_RE.search(detail_url)
    return match.group(1) if match else None


def _candidate_tls_topics(
    matched_apps: list[dict[str, Any]],
    local_repos: dict[str, str],
    extra_log_paths: list[str] | None = None,
) -> list[str]:
    seen: set[str] = set()
    topics: list[str] = []

    def _add(name: str) -> None:
        clean = re.sub(r"[^A-Za-z0-9_.-]", "", (name or "").strip())
        if clean and clean not in seen:
            seen.add(clean)
            topics.append(clean)

    for lp in extra_log_paths or []:
        _add(lp)
    for m in matched_apps:
        app = str(m.get("name") or "").strip()
        _add(app)
        if app in local_repos:
            _add(Path(local_repos[app]).name)
        for suffix in ("-service", "-api-service"):
            if app.endswith(suffix):
                stem = app[: -len(suffix)]
                _add(stem)
                _add(f"opt-{stem}")
    return topics[:8]


class FastContextCollector:
    """Concurrently pre-collect read-only Cockpit, Prometheus, TLS, and Git snapshots before `agy` starts."""

    def __init__(
        self,
        *,
        cockpit_binary: str = "cockpit",
        ve_binary: str = "ve",
        mcp_config_path: Path = DEFAULT_MCP_CONFIG,
        timeout_seconds: float = 15.0,
        http_client: httpx.Client | None = None,
    ):
        self.cockpit_binary = cockpit_binary
        self.ve_binary = ve_binary
        self.mcp_config_path = mcp_config_path
        self.timeout_seconds = timeout_seconds
        self.http_client = http_client

    def _run_cmd(self, cmd: list[str], *, cwd: str | None = None) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([cmd[0]]),
            )
            return proc.returncode, proc.stdout, proc.stderr
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return 1, "", ""

    def _fetch_cockpit_app_info(self, app: str) -> dict[str, str]:
        rc, out, _ = self._run_cmd(
            [self.cockpit_binary, "app", "info", app, "--no-color", "-o", "json"]
        )
        data = _parse_json_envelope(out) if rc == 0 else None
        if isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and (item.get("Name") or item.get("Namespace") or item.get("LogPath")):
                    return {str(k): str(v or "").strip() for k, v in item.items()}
        elif isinstance(data, dict) and (data.get("Name") or data.get("Namespace") or data.get("LogPath")):
            return {str(k): str(v or "").strip() for k, v in data.items()}
        return {}

    def _collect_cockpit_alert(self, alert: AlertCard) -> list[str]:
        alert_id = _extract_crane_alert_id(alert.detail_url)
        if not alert_id:
            return []
        rc, out, _ = self._run_cmd(
            [self.cockpit_binary, "alert", "describe", alert_id, "--no-color", "-o", "json"]
        )
        data = _parse_json_envelope(out) if rc == 0 else None
        if not isinstance(data, dict) or not (data.get("id") or data.get("status")):
            return []
        bits: list[str] = []
        status = str(data.get("status") or "").strip()
        if status:
            bits.append(f"实时状态={status}")
        obj_type = str(data.get("objectType") or "").strip()
        obj_id = str(data.get("objectId") or "").strip()
        if obj_type or obj_id:
            bits.append(f"对象={obj_type}:{obj_id}".strip(":"))
        followup = str(data.get("followupStatus") or "").strip()
        if followup:
            bits.append(f"跟进={followup}")
        fb_content = str(data.get("feedbackContent") or "").strip()
        fb_detail = _sanitize_error_line(str(data.get("feedbackDetail") or "").strip(), 100)
        if fb_content or fb_detail:
            bits.append(f"反馈={fb_content}{f'({fb_detail})' if fb_detail else ''}")
        if data.get("silenced") is True:
            bits.append("已静默=true")
        lines = [f"- Crane 告警详情 (`ID={alert_id}`): " + "，".join(bits)] if bits else []
        links = data.get("links")
        if isinstance(links, list):
            dash_urls = [
                f"{item.get('name')}: {item.get('url')}"
                for item in links[:2]
                if isinstance(item, dict) and item.get("url") and "grafana" in str(item.get("url")).lower()
            ]
            if dash_urls:
                lines.append(f"  - 关联监控链接: {' | '.join(dash_urls)}")
        return lines

    def _collect_cockpit_app(
        self,
        app: str,
        *,
        app_info: dict[str, str] | None = None,
        current_alert_id: str | None = None,
    ) -> list[str]:
        lines: list[str] = []
        info = app_info if app_info is not None else self._fetch_cockpit_app_info(app)
        namespace = (info.get("Namespace") or "").strip() or DEFAULT_PROD_NAMESPACE
        if info:
            meta_bits = [
                f"{lbl}={info[key]}"
                for lbl, key in (
                    ("TechStack", "TechStack"),
                    ("Namespace", "Namespace"),
                    ("LogPath", "LogPath"),
                    ("Repo", "RepoURL"),
                )
                if info.get(key)
            ]
            if meta_bits:
                lines.append(f"- `{app}` 元信息: {', '.join(meta_bits)}")

        # Discover active production clusters via cockpit 1.2.2 `app cluster list`
        cl_rc, cl_out, _ = self._run_cmd(
            [
                self.cockpit_binary,
                "app",
                "cluster",
                "list",
                app,
                "--environment",
                "pro",
                "--no-color",
                "-o",
                "json",
            ]
        )
        cl_data = _parse_json_envelope(cl_out) if cl_rc == 0 else None
        clusters: list[str] = []
        if isinstance(cl_data, list):
            for item in cl_data:
                if not isinstance(item, dict):
                    continue
                if str(item.get("Active") or "true").strip().lower() == "false":
                    continue
                slug = str(item.get("Cluster") or "").strip()
                if slug and slug not in clusters:
                    clusters.append(slug)
        if not clusters:
            clusters = [DEFAULT_PROD_CLUSTER]
        else:
            clusters.sort(key=lambda c: (0 if c == DEFAULT_PROD_CLUSTER else 1, c))
            clusters = clusters[:2]

        for cluster in clusters:
            wl_rc, wl_out, _ = self._run_cmd(
                [
                    self.cockpit_binary,
                    "service",
                    "workload",
                    "list",
                    "--cluster",
                    cluster,
                    "--namespace",
                    namespace,
                    "--app",
                    app,
                    "--no-color",
                    "-o",
                    "json",
                ]
            )
            wl_data = _parse_json_envelope(wl_out) if wl_rc == 0 else None
            if isinstance(wl_data, list):
                if wl_data:
                    items = [
                        f"`{w.get('Name')}` (Ready={w.get('Ready')}, Age={w.get('Age')})"
                        for w in wl_data[:5]
                        if isinstance(w, dict)
                    ]
                    lines.append(f"- `{app}` Workload ({cluster}/{namespace}): {', '.join(items)}")
                else:
                    lines.append(f"- `{app}` Workload ({cluster}/{namespace}): 无")

            pod_rc, pod_out, _ = self._run_cmd(
                [
                    self.cockpit_binary,
                    "service",
                    "pod",
                    "list",
                    "--cluster",
                    cluster,
                    "--namespace",
                    namespace,
                    "--app",
                    app,
                    "--no-color",
                    "-o",
                    "json",
                ]
            )
            pod_data = _parse_json_envelope(pod_out) if pod_rc == 0 else None
            if isinstance(pod_data, list) and pod_data:
                running = sum(1 for p in pod_data if isinstance(p, dict) and p.get("Status") == "Running")
                restarts = sum(_parse_int(p.get("RestartCount")) or 0 for p in pod_data if isinstance(p, dict))
                unhealthy = [
                    f"{p.get('Name')}({p.get('Status')},R={p.get('RestartCount')})"
                    for p in pod_data
                    if isinstance(p, dict) and (p.get("Status") != "Running" or (_parse_int(p.get("RestartCount")) or 0) > 0)
                ]
                extra = f"，异常/重启 Pod: {', '.join(unhealthy[:4])}" if unhealthy else ""
                cluster_tag = f" ({cluster})" if len(clusters) > 1 else ""
                lines.append(f"- `{app}` Pods{cluster_tag}: {running}/{len(pod_data)} Running，总重启={restarts}{extra}")

        rel_rc, rel_out, _ = self._run_cmd(
            [self.cockpit_binary, "deploy", "release", "list", "--app", app, "--no-color", "-o", "json"]
        )
        rel_data = _parse_json_envelope(rel_out) if rel_rc == 0 else None
        if isinstance(rel_data, list) and rel_data:
            prod_rels = [r for r in rel_data if isinstance(r, dict) and str(r.get("Cluster") or "").startswith("prod")]
            chosen = (prod_rels or [r for r in rel_data if isinstance(r, dict)])[:4]
            rel_bits = [
                f"ID={r.get('ID')} [{r.get('Cluster')}] {r.get('Version')} commit={r.get('CommitID')} "
                f"at={r.get('DeployedAt')} status={r.get('ReleaseStatus')} ({r.get('Name')})"
                for r in chosen
            ]
            lines.append(f"- `{app}` 近期发布: " + "；".join(rel_bits))

        # Check concurrent firing alerts related to this app via cockpit 1.2.2 `alert related`
        al_rc, al_out, _ = self._run_cmd(
            [self.cockpit_binary, "alert", "related", "--app", app, "--no-color", "-o", "json"]
        )
        al_data = _parse_json_envelope(al_out) if al_rc == 0 else None
        if isinstance(al_data, list) and al_data:
            firing = [
                a
                for a in al_data
                if isinstance(a, dict)
                and str(a.get("Status") or "").strip().lower() == "firing"
                and str(a.get("ID") or "").strip() != (current_alert_id or "")
            ]
            if firing:
                rel_alerts = [
                    f"ID={a.get('ID')} [{a.get('Severity')}] {a.get('Name')} (since {a.get('StartsAt')})"
                    for a in firing[:4]
                ]
                lines.append(f"- `{app}` 其他触发中关联告警: " + "；".join(rel_alerts))
        return lines

    def _prom_request(
        self,
        client: httpx.Client,
        base_url: str,
        endpoint: str,
        params: dict[str, Any],
    ) -> list[dict[str, Any]]:
        try:
            resp = client.get(f"{base_url}/{endpoint}", params=params, timeout=self.timeout_seconds)
            if resp.status_code != 200:
                return []
            body = resp.json()
        except (httpx.HTTPError, ValueError):
            return []
        if not isinstance(body, dict) or body.get("status") != "success":
            return []
        result = body.get("data", {}).get("result")
        return [r for r in result if isinstance(r, dict)] if isinstance(result, list) else []

    def _summarize_range_series(
        self,
        series_list: list[dict[str, Any]],
        label_keys: tuple[str, ...],
        *,
        max_series: int = 6,
    ) -> list[str]:
        lines: list[str] = []
        for series in series_list[:max_series]:
            metric = series.get("metric") if isinstance(series.get("metric"), dict) else {}
            values = series.get("values") if isinstance(series.get("values"), list) else []
            parsed_pts: list[tuple[float, float]] = []
            for pt in values:
                if not isinstance(pt, list) or len(pt) < 2:
                    continue
                try:
                    parsed_pts.append((float(pt[0]), float(pt[1])))
                except (ValueError, TypeError):
                    continue
            if not parsed_pts:
                continue
            label_parts = [f"{k}={metric[k]}" for k in label_keys if metric.get(k)]
            tag = ",".join(label_parts) or "series"
            first_ts, first_v = parsed_pts[0]
            last_ts, last_v = parsed_pts[-1]
            max_ts, max_v = max(parsed_pts, key=lambda x: x[1])
            min_ts, min_v = min(parsed_pts, key=lambda x: x[1])
            lines.append(
                f"  - `{tag}`: 始 {_fmt_num(first_v)} ({_fmt_ts_hm(first_ts)}) → "
                f"峰 {_fmt_num(max_v)} ({_fmt_ts_hm(max_ts)}) → "
                f"谷 {_fmt_num(min_v)} ({_fmt_ts_hm(min_ts)}) → "
                f"末 {_fmt_num(last_v)} ({_fmt_ts_hm(last_ts)})"
            )
        return lines

    def _collect_prometheus(
        self,
        alert: AlertCard,
        matched_names: list[str],
        alert_dt: datetime,
        now_dt: datetime,
    ) -> list[str]:
        g_url, g_tok, cfg_err = _load_grafana_credentials(self.mcp_config_path)
        if cfg_err or not g_url or not g_tok:
            return []
        owns_client = self.http_client is None
        host = (urlparse(g_url).hostname or "").lower()
        bypass_proxy = host.endswith(".aihuishou.com")
        client = self.http_client or httpx.Client(
            headers={"Authorization": f"Bearer {g_tok}"},
            timeout=httpx.Timeout(self.timeout_seconds),
            limits=httpx.Limits(max_connections=8, max_keepalive_connections=8),
            follow_redirects=False,
            trust_env=not bypass_proxy,
        )
        headers = {"Authorization": f"Bearer {g_tok}"}
        if not owns_client:
            client.headers.update(headers)

        lines: list[str] = []
        try:
            title_lower = alert.title.lower()
            res_type = (alert.resource_type or "").lower()
            raw_target = alert.instance_name or alert.resource_target or ""
            is_mysql = res_type == "mysql" or "mysql" in title_lower
            is_redis = res_type == "redis" or "redis" in title_lower
            is_oceanbase = res_type == "oceanbase" or "oceanbase" in title_lower
            is_es = res_type in {"es", "elasticsearch"} or "elasticsearch" in title_lower or bool(re.search(r"\bes\b", title_lower))
            is_mongo = res_type == "mongodb" or "mongo" in title_lower
            is_kafka = res_type == "kafka" or "kafka" in title_lower
            is_mq = res_type == "mq" or "rocketmq" in title_lower or "mq" in title_lower
            is_xxl = "xxl" in title_lower
            is_error_or_latency = any(
                k in title_lower
                for k in ("错误", "5xx", "429", "异常", "超时", "失败", "耗时", "支付", "三方", "code", "熔断")
            )
            end_sec = int(now_dt.timestamp())

            # (datasource_uid, title, expr, start_sec, step, label_keys)
            queries: list[tuple[str, str, str, int, int, tuple[str, ...]]] = []

            if is_mysql and raw_target:
                base_alias = _mysql_base_alias(raw_target)
                if base_alias:
                    selector = f'alias=~"{base_alias}.*"'
                    start_sec = int((alert_dt - timedelta(hours=6)).timestamp())
                    step = max(300, int((end_sec - start_sec) / 80))
                    for title, expr in (
                        ("MySQL CPU 使用率 (%)", f"database:cpu:util{{{selector}}}"),
                        ("MySQL 磁盘使用率 (%)", f"database:disk:util{{{selector}}}"),
                        ("MySQL 连接数使用率 (%)", f"database:mysql:connect:util{{{selector}}}"),
                        ("MySQL 慢查询数 slowlog", f"database:mysql:slowlog:total{{{selector}}}"),
                        ("MySQL 长事务数", f"database:long_transaction:count{{{selector}}} > 0"),
                        ("MySQL 行锁等待", f"database:innodb:lock:row:wait{{{selector}}} > 0"),
                        ("MySQL 用户数据 userdata (KiB)", f"database:mysql:store:userdata{{{selector}}}"),
                        ("MySQL 日志空间 logdata (KiB)", f"database:mysql:store:logdata{{{selector}}}"),
                        ("MySQL 临时空间 tmpspace (KiB)", f"database:mysql:store:tmpspace{{{selector}}}"),
                        ("MySQL 主从延迟 behind_master (s)", f"database:mysql:behind:master{{{selector}}}"),
                        ("MySQL QPS", f"database:mysql:qps{{{selector}}}"),
                        ("MySQL TPS", f"database:mysql:tps{{{selector}}}"),
                        ("MySQL 磁盘 IO 利用率 (%)", f"database:io:util{{{selector}}}"),
                    ):
                        queries.append((PROMETHEUS_DATASOURCE_UID, title, expr, start_sec, step, ("alias",)))

            if is_redis and raw_target:
                alias_clean = _safe_prom_val(raw_target)
                if alias_clean:
                    selector = f'alias="{alias_clean}"'
                    start_sec = int((alert_dt - timedelta(hours=2)).timestamp())
                    step = max(120, int((end_sec - start_sec) / 80))
                    for title, expr in (
                        ("Redis Proxy 入向带宽 (MiB/s)", f"max by (alias) (redis:proxy:net_in{{{selector}}}) / 1048576"),
                        ("Redis Proxy 出向带宽 (MiB/s)", f"max by (alias) (redis:proxy:net_out{{{selector}}}) / 1048576"),
                        ("Redis Proxy CPU 使用率 (%)", f"max by (alias) (redis:proxy:cpu_util{{{selector}}})"),
                        ("Redis Master CPU 使用率 (%)", f'max by (alias) (redis:extend:cpu_util{{{selector}, role="master"}})'),
                        ("Redis 内存使用率 (%)", f"redis:cluster:memory_usage{{{selector}}}"),
                        ("Redis 连接数使用率 (%)", f"redis:cluster:conn_usage{{{selector}}}"),
                        ("Redis 集群入向带宽 net_io_in_per_sec", f"redis:cluster:net_io_in_per_sec{{{selector}}}"),
                        ("Redis 集群出向带宽 net_io_out_per_sec", f"redis:cluster:net_io_out_per_sec{{{selector}}}"),
                        ("Redis OPS", f"redis:cluster:instantaneous_ops_per_sec{{{selector}}}"),
                        ("Redis 淘汰键 evicted_keys", f"redis:cluster:evicted_keys{{{selector}}} > 0"),
                        ("Redis 慢日志 slowlog_times", f"redis:cluster:slowlog_times{{{selector}}} > 0"),
                        (
                            "Redis 故障切换 failover",
                            f"(redis:cluster:master_in_failover{{{selector}}} > 0) or (redis:cluster:proxy_in_failover{{{selector}}} > 0)",
                        ),
                    ):
                        queries.append((PROMETHEUS_DATASOURCE_UID, title, expr, start_sec, step, ("alias",)))

            if is_oceanbase and raw_target:
                ob_target = _safe_prom_val(raw_target)
                if ob_target:
                    start_sec = int((alert_dt - timedelta(hours=2)).timestamp())
                    step = max(120, int((end_sec - start_sec) / 80))
                    for title, expr in (
                        (
                            "OceanBase 租户 CPU 使用率 (%)",
                            f'sum by (ob_cluster_name, tenant_name) (rate(ob_sysstat{{stat_id="140013", tenant_name=~".*{ob_target}.*"}}[5m])) '
                            f'/ sum by (ob_cluster_name, tenant_name) (ob_sysstat{{stat_id="140005", tenant_name=~".*{ob_target}.*"}}) / 100',
                        ),
                        (
                            "OceanBase 活跃会话数",
                            f'sum by (ob_cluster_name, tenant_name) (ob_session_active_num{{tenant_name=~".*{ob_target}.*"}})',
                        ),
                        (
                            "OceanBase Clog 同步延迟 (s)",
                            f'max by (ob_cluster_name, tenant_name) (ob_clog_max_sync_delay_seconds{{tenant_name=~".*{ob_target}.*"}})',
                        ),
                        (
                            "OceanBase MemStore 活跃占比 (%)",
                            f'sum by (ob_cluster_name, tenant_name) (ob_memstore_active_bytes{{tenant_name=~".*{ob_target}.*"}}) '
                            f'/ sum by (ob_cluster_name, tenant_name) (ob_memstore_freeze_trigger_bytes{{tenant_name=~".*{ob_target}.*"}}) * 100',
                        ),
                    ):
                        queries.append(
                            (PROMETHEUS_DATASOURCE_UID, title, expr, start_sec, step, ("ob_cluster_name", "tenant_name"))
                        )

            if is_es and raw_target:
                es_alias = _safe_prom_val(raw_target)
                if es_alias:
                    selector = f'alias=~".*{es_alias}.*"'
                    start_sec = int((alert_dt - timedelta(hours=2)).timestamp())
                    step = max(120, int((end_sec - start_sec) / 80))
                    for title, expr in (
                        ("ES 集群状态 (1=异常)", f"es:instance:status{{{selector}}}"),
                        ("ES 磁盘使用率 (%)", f"max by (alias) (es:node:fs_used_percent_0_100{{{selector}}})"),
                        ("ES CPU 使用率 (%)", f"max by (alias) (es:container:cpu:util{{{selector}}})"),
                        ("ES JVM 堆内存使用率 (%)", f"max by (alias) (es:node:jvm_heap_used_percent{{{selector}}})"),
                        ("ES 查询拒绝数", f"sum by (alias) (es:node:search_rejected{{{selector}}}) > 0"),
                        ("ES 写入拒绝数", f"sum by (alias) (es:node:write_rejected{{{selector}}}) > 0"),
                    ):
                        queries.append((PROMETHEUS_DATASOURCE_UID, title, expr, start_sec, step, ("alias",)))

            if is_mongo and raw_target:
                mg_alias = _safe_prom_val(raw_target)
                if mg_alias:
                    selector = f'alias=~".*{mg_alias}.*"'
                    start_sec = int((alert_dt - timedelta(hours=2)).timestamp())
                    step = max(120, int((end_sec - start_sec) / 80))
                    for title, expr in (
                        ("MongoDB CPU 使用率 (%)", f"max by (alias) (mongo:instance:cpu_percent{{{selector}}})"),
                        ("MongoDB 内存使用率 (%)", f"max by (alias) (mongo:instance:mem_percent{{{selector}}})"),
                        ("MongoDB 磁盘使用率 (%)", f"max by (alias) (mongo:instance:disk_percent{{{selector}}})"),
                        ("MongoDB 连接数使用率 (%)", f"max by (alias) (mongo:instance:connection_percent{{{selector}}})"),
                        ("MongoDB 主从切换 ha_flag", f"max by (alias) (mongo:instance:ha_flag{{{selector}}}) > 0"),
                        ("MongoDB 主从延迟 (s)", f"max by (alias) (mongo:instance:node_time_lag_to_primary{{{selector}}})"),
                        ("MongoDB QPS", f"sum by (alias) (mongo:instance:op_qps{{{selector}}})"),
                    ):
                        queries.append((PROMETHEUS_DATASOURCE_UID, title, expr, start_sec, step, ("alias",)))

            if is_kafka and raw_target:
                kf_alias = _safe_prom_val(raw_target)
                if kf_alias:
                    selector = f'alias=~".*{kf_alias}.*"'
                    start_sec = int((alert_dt - timedelta(hours=2)).timestamp())
                    step = max(120, int((end_sec - start_sec) / 80))
                    queries.append(
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            "Kafka 消费积压 Top5",
                            f"topk(5, sum by (alias, topic, consumergroup) (kafka:normalized:consumer_lag{{{selector}}}) > 0)",
                            start_sec,
                            step,
                            ("alias", "topic", "consumergroup"),
                        )
                    )
                    queries.append(
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            "Kafka CPU 使用率 (%)",
                            f"max by (alias) (kafka:normalized:cpu_percent{{{selector}}})",
                            start_sec,
                            step,
                            ("alias",),
                        )
                    )
                    queries.append(
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            "Kafka 磁盘使用率 (%)",
                            f"max by (alias) (kafka:normalized:disk_percent{{{selector}}})",
                            start_sec,
                            step,
                            ("alias",),
                        )
                    )

            if is_mq:
                mq_start = int((alert_dt - timedelta(hours=2)).timestamp())
                mq_step = max(120, int((end_sec - mq_start) / 80))
                haystack = f"{alert.summary} " + " ".join(alert.fields.values())
                gid_match = re.search(r"\b(GID_[A-Za-z0-9_-]+)\b", haystack)
                gid_filter = f', groupId="{gid_match.group(1)}"' if gid_match else ""
                queries.append(
                    (
                        CLOUDMONITOR_DATASOURCE_UID,
                        "RocketMQ 消费延迟 Top5 (分钟)",
                        f'topk(5, last_over_time(AliyunRocketmq_ConsumerLagLatencyPerGidTopic{{rocketmq_name="pro", instanceId="{DEFAULT_ROCKETMQ_INSTANCE_ID}"{gid_filter}}}[10m]) / 1000 / 60 > 0)',
                        mq_start,
                        mq_step,
                        ("groupId", "topic"),
                    )
                )
                queries.append(
                    (
                        CLOUDMONITOR_DATASOURCE_UID,
                        "RocketMQ 死信增量 Top5 (30m)",
                        f'topk(5, sum_over_time(AliyunRocketmq_SendDLQMessageCountPerGidTopic{{rocketmq_name="pro", instanceId="{DEFAULT_ROCKETMQ_INSTANCE_ID}"{gid_filter}}}[30m]) > 0)',
                        mq_start,
                        mq_step,
                        ("groupId", "topic"),
                    )
                )
                queries.append(
                    (
                        CLOUDMONITOR_DATASOURCE_UID,
                        "RocketMQ 实例限流 (Send/Receive)",
                        f'(AliyunRocketmq_ThrottledSendRequestsPerInstance{{instanceId="{DEFAULT_ROCKETMQ_INSTANCE_ID}"}} > 0) or '
                        f'(AliyunRocketmq_ThrottledReceiveRequestsPerInstance{{instanceId="{DEFAULT_ROCKETMQ_INSTANCE_ID}"}} > 0)',
                        mq_start,
                        mq_step,
                        ("instanceId",),
                    )
                )

            # Always include primary app core K8s/Istio/JVM/Pool/Thread health
            primary_app = matched_names[0] if matched_names else ""
            if primary_app:
                safe_app = _safe_prom_val(primary_app)
                app_start = int((alert_dt - timedelta(hours=2)).timestamp())
                app_step = max(60, int((end_sec - app_start) / 90))
                queries.extend(
                    [
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} Deployment 就绪副本数",
                            f'kube_deployment_status_replicas_ready{{deployment=~"{safe_app}.*"}}',
                            app_start,
                            app_step,
                            ("deployment",),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} Istio 5xx 速率 (req/s)",
                            f'sum by (destination_workload, response_code) (rate(istio_requests_total{{destination_workload=~"{safe_app}.*", reporter="destination", response_code=~"5.."}}[5m])) > 0',
                            app_start,
                            app_step,
                            ("destination_workload", "response_code"),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} Istio 总请求速率 (req/s)",
                            f'sum by (destination_workload) (rate(istio_requests_total{{destination_workload=~"{safe_app}.*", reporter="destination"}}[5m]))',
                            app_start,
                            app_step,
                            ("destination_workload",),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} Istio P95 耗时 (ms)",
                            f'histogram_quantile(0.95, sum by (le, destination_app) (rate(istio_request_duration_milliseconds_bucket{{destination_app="{safe_app}", reporter="destination"}}[5m])))',
                            app_start,
                            app_step,
                            ("destination_app",),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} 容器 CPU 使用率 (%)",
                            f'sum by (container) (rate(container_cpu_usage_seconds_total{{container="{safe_app}", image!=""}}[5m])) '
                            f'/ sum by (container) (kube_pod_container_resource_limits{{container="{safe_app}", resource="cpu"}}) * 100',
                            app_start,
                            app_step,
                            ("container",),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} 容器内存使用率 (%)",
                            f'sum by (container) (container_memory_working_set_bytes{{container="{safe_app}", image!=""}}) '
                            f'/ sum by (container) (kube_pod_container_resource_limits{{container="{safe_app}", resource="memory"}}) * 100',
                            app_start,
                            app_step,
                            ("container",),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} CPU Throttle 限流占比 (>1%)",
                            f'(sum by (container) (rate(container_cpu_cfs_throttled_periods_total{{container="{safe_app}"}}[5m])) '
                            f'/ sum by (container) (rate(container_cpu_cfs_periods_total{{container="{safe_app}"}}[5m])) * 100) > 1',
                            app_start,
                            app_step,
                            ("container",),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} 容器重启增量 (15m)",
                            f'sum by (container) (increase(kube_pod_container_status_restarts_total{{container="{safe_app}"}}[15m])) > 0',
                            app_start,
                            app_step,
                            ("container",),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} JVM 堆内存使用率 (%)",
                            f'sum by (container) (jvm_memory_used_bytes{{area="heap", container="{safe_app}"}}) '
                            f'/ sum by (container) (jvm_memory_max_bytes{{area="heap", container="{safe_app}"}}) * 100',
                            app_start,
                            app_step,
                            ("container",),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} HikariCP 活跃连接数",
                            f'max by (container, pool) (hikaricp_connections_active{{container="{safe_app}"}})',
                            app_start,
                            app_step,
                            ("container", "pool"),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} HikariCP 获取连接超时 (5m)",
                            f'sum by (container, pool) (increase(hikaricp_connections_timeout_total{{container="{safe_app}"}}[5m])) > 0',
                            app_start,
                            app_step,
                            ("container", "pool"),
                        ),
                        (
                            PROMETHEUS_DATASOURCE_UID,
                            f"{safe_app} Tomcat 繁忙线程数",
                            f'max by (container) (tomcat_threads_busy_threads{{container="{safe_app}"}})',
                            app_start,
                            app_step,
                            ("container",),
                        ),
                    ]
                )
                if is_error_or_latency:
                    queries.extend(
                        [
                            (
                                PROMETHEUS_DATASOURCE_UID,
                                f"{safe_app} 链路报错接口/异常 Top5",
                                f'topk(5, sum by (span_name, exception_type, url_full_path) (rate(traces_span_metrics_events_total{{service_name="{safe_app}", status_code="STATUS_CODE_ERROR", span_kind="SPAN_KIND_SERVER"}}[5m])) > 0)',
                                app_start,
                                app_step,
                                ("span_name", "exception_type", "url_full_path"),
                            ),
                            (
                                PROMETHEUS_DATASOURCE_UID,
                                f"{safe_app} 三方 Feign 失败 Top5",
                                f'topk(5, sum by (type, errorCode) (increase(feign_client_response_code_total{{container="{safe_app}", success!="true"}}[5m])) > 0)',
                                app_start,
                                app_step,
                                ("type", "errorCode"),
                            ),
                        ]
                    )
                if is_xxl:
                    queries.extend(
                        [
                            (
                                PROMETHEUS_DATASOURCE_UID,
                                f"{safe_app} XXL-JOB 执行失败 (15m)",
                                f'sum by (app, code) (increase(app_xxl_job_execution_duration_milliseconds_count{{app="{safe_app}", code!="200"}}[15m])) > 0',
                                app_start,
                                app_step,
                                ("app", "code"),
                            ),
                            (
                                PROMETHEUS_DATASOURCE_UID,
                                f"{safe_app} XXL-JOB 调度失败 (15m)",
                                f'sum by (app, code) (increase(app_xxl_job_trigger_count_total{{app="{safe_app}", code!="200"}}[15m])) > 0',
                                app_start,
                                app_step,
                                ("app", "code"),
                            ),
                        ]
                    )

            def _exec_query(item: tuple[str, str, str, int, int, tuple[str, ...]]) -> tuple[str, list[str]]:
                ds_uid, title, expr, start_sec, step, label_keys = item
                base = f"{g_url}/api/datasources/proxy/uid/{ds_uid}/api/v1"
                series = self._prom_request(
                    client,
                    base,
                    "query_range",
                    {"query": expr, "start": start_sec, "end": end_sec, "step": step},
                )
                return title, self._summarize_range_series(series, label_keys)

            if owns_client and len(queries) > 1:
                with ThreadPoolExecutor(max_workers=min(6, len(queries))) as pool:
                    results = list(pool.map(_exec_query, queries))
            else:
                results = [_exec_query(q) for q in queries]

            for title, summary in results:
                if summary:
                    lines.append(f"- **{title}**:")
                    lines.extend(summary)
        finally:
            if owns_client:
                client.close()
        return lines

    def _tls_query(self, topic_id: str, query: str, start_ms: int, end_ms: int) -> list[dict[str, Any]] | None:
        payload = json.dumps(
            {
                "TopicId": topic_id,
                "Query": query,
                "StartTime": start_ms,
                "EndTime": end_ms,
            },
            ensure_ascii=False,
        )
        rc, out, _ = self._run_cmd(
            [
                self.ve_binary,
                "volclog",
                "--profile",
                DEFAULT_VE_PROFILE,
                "tool",
                "exec",
                "log.search",
                "--input",
                payload,
            ]
        )
        if rc != 0:
            return None
        body = _parse_json_envelope(out)
        if not isinstance(body, dict) or body.get("error"):
            return None
        analysis = (body.get("data") or {}).get("AnalysisResult")
        rows = analysis.get("Data") if isinstance(analysis, dict) else None
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    def _collect_tls(
        self,
        matched_apps: list[dict[str, Any]],
        local_repos: dict[str, str],
        alert_dt: datetime,
        recovered_dt: datetime | None,
        now_dt: datetime,
        extra_log_paths: list[str] | None = None,
    ) -> list[str]:
        candidates = _candidate_tls_topics(matched_apps, local_repos, extra_log_paths=extra_log_paths)
        if not candidates:
            return []
        topic_filter = " OR ".join(f'topic: "{t}"' for t in candidates)
        win_start = alert_dt - timedelta(minutes=15)
        win_end = min(now_dt, (recovered_dt or alert_dt) + timedelta(minutes=15))
        if win_end <= win_start:
            win_end = win_start + timedelta(minutes=30)
        recent_start = now_dt - timedelta(minutes=30)

        w_s, w_e = int(win_start.timestamp() * 1000), int(win_end.timestamp() * 1000)
        r_s, r_e = int(recent_start.timestamp() * 1000), int(now_dt.timestamp() * 1000)

        count_sql = f"({topic_filter}) | select topic, count(*) as cnt group by topic order by cnt desc limit 10"
        access_sql = (
            f"({topic_filter}) | select topic, count(*) as total, "
            "count_if(httpCode >= 500) as err5xx group by topic order by total desc limit 10"
        )
        snippet_sql = (
            f"({topic_filter}) | select topic, substr(__content__, 1, 220) as snippet, "
            "count(*) as cnt group by topic, snippet order by cnt desc limit 5"
        )

        with ThreadPoolExecutor(max_workers=3) as pool:
            f_err_win = pool.submit(self._tls_query, TLS_ERROR_TOPIC_ID, count_sql, w_s, w_e)
            f_warn_win = pool.submit(self._tls_query, TLS_WARN_TOPIC_ID, count_sql, w_s, w_e)
            f_err_now = pool.submit(self._tls_query, TLS_ERROR_TOPIC_ID, count_sql, r_s, r_e)
            f_warn_now = pool.submit(self._tls_query, TLS_WARN_TOPIC_ID, count_sql, r_s, r_e)
            f_acc_win = pool.submit(self._tls_query, TLS_ACCESS_TOPIC_ID, access_sql, w_s, w_e)

            err_win = f_err_win.result()
            warn_win = f_warn_win.result()
            err_now = f_err_now.result()
            warn_now = f_warn_now.result()
            acc_win = f_acc_win.result()

        lines = [
            f"- 预采 TLS `topic` 候选: `{', '.join(candidates)}`",
            f"- 告警窗口 ({win_start.strftime('%m-%d %H:%M')}~{win_end.strftime('%m-%d %H:%M')}): "
            f"error={_format_tls_counts(err_win)} | warn={_format_tls_counts(warn_win)} | "
            f"access={_format_tls_access(acc_win)}",
            f"- 近 30 分钟 ({recent_start.strftime('%H:%M')}~{now_dt.strftime('%H:%M')}): "
            f"error={_format_tls_counts(err_now)} | warn={_format_tls_counts(warn_now)}",
        ]

        # Fetch top error/warn snippets only when non-zero in the alert window.
        snippet_tasks: list[tuple[str, str]] = []
        if err_win:
            snippet_tasks.append(("error", TLS_ERROR_TOPIC_ID))
        if warn_win:
            snippet_tasks.append(("warn", TLS_WARN_TOPIC_ID))
        if snippet_tasks:
            with ThreadPoolExecutor(max_workers=len(snippet_tasks)) as pool:
                futs = [(lbl, pool.submit(self._tls_query, tid, snippet_sql, w_s, w_e)) for lbl, tid in snippet_tasks]
                for lbl, fut in futs:
                    rows = fut.result() or []
                    for row in rows[:3]:
                        snippet = _sanitize_error_line(str(row.get("snippet") or ""), 200)
                        if snippet:
                            lines.append(f"  - [{lbl}样本] `{row.get('topic')}` ×{row.get('cnt')}: `{snippet}`")
        return lines

    def _collect_git_logs(self, local_repos: dict[str, str]) -> list[str]:
        lines: list[str] = []
        for app, repo_path in list(local_repos.items())[:2]:
            rc, out, _ = self._run_cmd(
                ["git", "-C", repo_path, "log", "-n", "6", "--date=short", "--format=%h %ad %an %s"]
            )
            if rc == 0 and out.strip():
                commits = [line.strip() for line in out.strip().splitlines()[:6]]
                lines.append(f"- `{app}` 本地仓库最近提交 (`{repo_path}`):")
                lines.extend(f"  - `{c}`" for c in commits)
        return lines

    def collect(
        self,
        alert: AlertCard,
        matched_apps: list[dict[str, Any]],
        local_repos: dict[str, str],
    ) -> tuple[str, float]:
        started = time.monotonic()
        now_dt = datetime.now(TIMEZONE)
        alert_dt = _parse_cst_datetime(alert.alert_time) or _parse_cst_datetime(alert.create_time) or now_dt
        recovered_dt: datetime | None = None
        for entry in reversed(alert.timeline):
            if "恢复" in entry:
                recovered_dt = _parse_cst_datetime(entry)
                if recovered_dt is not None:
                    break

        matched_names = [str(m.get("name") or "").strip() for m in matched_apps if m.get("name")]
        primary_apps = matched_names[:2]
        current_alert_id = _extract_crane_alert_id(alert.detail_url)

        # Quick parallel `cockpit app info` lookup first (~0.12s) to supply exact Namespace & LogPath to TLS/Cockpit.
        app_infos: dict[str, dict[str, str]] = {}
        extra_log_paths: list[str] = []
        if primary_apps:
            with ThreadPoolExecutor(max_workers=len(primary_apps)) as info_pool:
                info_futs = {app: info_pool.submit(self._fetch_cockpit_app_info, app) for app in primary_apps}
                for app, fut in info_futs.items():
                    info = fut.result()
                    app_infos[app] = info
                    lp = (info.get("LogPath") or "").strip()
                    if lp:
                        extra_log_paths.append(lp)

        with ThreadPoolExecutor(max_workers=6) as pool:
            alert_fut = pool.submit(self._collect_cockpit_alert, alert)
            cockpit_futs = [
                pool.submit(
                    self._collect_cockpit_app,
                    app,
                    app_info=app_infos.get(app, {}),
                    current_alert_id=current_alert_id,
                )
                for app in primary_apps
            ]
            prom_fut = pool.submit(self._collect_prometheus, alert, matched_names, alert_dt, now_dt)
            tls_fut = pool.submit(
                self._collect_tls,
                matched_apps,
                local_repos,
                alert_dt,
                recovered_dt,
                now_dt,
                extra_log_paths,
            )
            git_fut = pool.submit(self._collect_git_logs, local_repos)

            cockpit_lines: list[str] = alert_fut.result()
            for fut in cockpit_futs:
                cockpit_lines.extend(fut.result())
            prom_lines = prom_fut.result()
            tls_lines = tls_fut.result()
            git_lines = git_fut.result()

        elapsed = round(time.monotonic() - started, 2)
        sections: list[str] = []
        if cockpit_lines:
            sections.extend(["**Cockpit 线上实例与发布快照：**", *cockpit_lines, ""])
        if prom_lines:
            sections.extend(["**Prometheus 关键指标趋势快照：**", *prom_lines, ""])
        if tls_lines:
            sections.extend(["**TLS 生产日志聚合快照（`pro-jd-sh-service`）：**", *tls_lines, ""])
        if git_lines:
            sections.extend(["**本地源码近期提交：**", *git_lines, ""])
        return "\n".join(sections).strip(), elapsed


def _format_tls_counts(rows: list[dict[str, Any]] | None) -> str:
    if rows is None:
        return "查询失败/超时"
    if not rows:
        return "0"
    return ", ".join(f"{r.get('topic')}={r.get('cnt')}" for r in rows[:5])


def _format_tls_access(rows: list[dict[str, Any]] | None) -> str:
    if rows is None:
        return "查询失败/超时"
    if not rows:
        return "0"
    return ", ".join(f"{r.get('topic')}={r.get('total')}(5xx={r.get('err5xx')})" for r in rows[:5])


def build_diagnosis_prompt(
    alert: AlertCard,
    matched_apps: list[dict[str, Any]],
    local_repos: dict[str, str],
    preflight_statuses: list[ToolStatus] | None = None,
    fast_context_markdown: str | None = None,
) -> str:
    """Build a read-only production SRE diagnosis prompt for `agy --print`."""
    apps_lines = [
        f"- `{m['name']}`（团队：{m.get('team') or '-'}，类型：{m.get('type') or '-'}，Maintainers：{m.get('maintainers') or '-'}）"
        for m in matched_apps
    ]
    repo_lines = (
        [f"- `{app}` -> `{path}`" for app, path in local_repos.items()]
        if local_repos
        else ["- 未在 ~/Projects/rere 发现同名本地目录，如有需要可用 `glab` 只读查询 `code.aihuishou.com`"]
    )
    fields_json = json.dumps(alert.fields, ensure_ascii=False, indent=2)
    timeline_text = "\n".join(f"- {item}" for item in alert.timeline) if alert.timeline else "- （卡片暂无时间线）"
    status_hint = (
        "卡片时间线显示该告警已恢复（仍需完成根因分析、复核当前是否彻底恢复无残余异常，并给出复发止血预案和根治建议）。"
        if alert.is_recovered
        else "卡片时间线显示该告警仍在触发中，请优先确认当前实时状态与现阶段最快止血方案！"
    )

    preflight_block = ""
    if preflight_statuses:
        ok_names = [s.tool for s in preflight_statuses if s.ok]
        bad_lines = [
            f"- ❌ {s.tool}：{s.reason or '不可用'}（无需重复尝试，直接基于其余可用工具诊断）"
            for s in preflight_statuses
            if not s.ok
        ]
        preflight_parts = ["\n**触发前工具可用性预检结果：**"]
        if ok_names:
            preflight_parts.append(f"- ✅ 可用：{'、'.join(ok_names)}")
        preflight_parts.extend(bad_lines)
        preflight_block = "\n".join(preflight_parts) + "\n"

    fast_context_block = ""
    if fast_context_markdown and fast_context_markdown.strip():
        fast_context_block = f"""
## 已预采的一手线上快照（由守护进程并发实时拉取，可直接引用，避免重复查询）
{fast_context_markdown.strip()}
"""

    return f"""你是资深线上 SRE 与研发排障专家。你正在为应用负责人「张磊」自动分析一条来自飞书群 `【PRO】SRE 告警` 的真实生产告警。

## 严格安全与输出边界（必须无条件遵守）
1. **严格只读**：严禁执行任何生产变更操作（严禁发布/重启/回滚/扩缩容/切流/执行写库或 DDL/修改 Apollo 配置/修改本地源码或提交 git）。你只负责诊断并给出可执行建议。
2. **禁止浏览器**：严禁使用 Google Chrome 或任何浏览器工具。
3. **禁止发飞书**：严禁调用 `lark-cli` 发送消息；你的全部工作是直接返回最终 Markdown 诊断报告，外层守护进程会统一归档到飞书知识库并推送私聊。
4. **凭据脱敏**：输出中严禁出现任何 Token、AK/SK、密码、连接串、Cookie 或敏感环境变量值。
5. **证据优先、不编造**：所有日志数字、指标值、异常栈、SQL 结果、代码路径与发布版本必须来自上方预采快照或本次补充实查的一手证据；未查证的推断必须显式标注「推测/待核实」。

## 告警卡片结构化信息
- **告警标题**：{alert.title}
- **告警等级**：{alert.severity}
- **触发时间**：{alert.alert_time}
- **告警编号**：{alert.alert_code}
- **告警标签**：{", ".join(alert.tags) if alert.tags else "-"}
- **负责团队**：{", ".join(alert.teams) if alert.teams else "-"}
- **相关应用字段**：{", ".join(alert.related_apps) if alert.related_apps else "（空，按服务字段兜底）"}
- **告警摘要**：{alert.summary or "-"}
- **Crane 告警详情**：{alert.detail_url or "-"}
- **状态提示**：{status_hint}

**命中的张磊负责应用（由 `cockpit app list` 确认）：**
{chr(10).join(apps_lines)}

**本地源码目录定位：**
{chr(10).join(repo_lines)}
{preflight_block}
**卡片原始字段：**
```json
{fields_json}
```

**卡片时间线：**
{timeline_text}
{fast_context_block}
## 固定基础设施速查表（直接复用，严禁浪费轮次做发现类查询；按当前告警所属域按需选用指标）
- **不要再调** `grafana.list_datasources`、`grafana.search_dashboards`、`cockpit cluster list`、`cockpit ... --help` 或读取 `cockpit-crane.md`！以下固定标识已核验有效：
  - **Grafana Prometheus 主数据源 UID**：`{PROMETHEUS_DATASOURCE_UID}`（`pro-global-VictoriaMetrics`）
    - **应用入口 / 接口 / 链路**：`istio_requests_total`（`reporter="destination"/"source"`, `destination_app`/`destination_workload`, `response_code`）、`istio_request_duration_milliseconds_bucket`（P95）、`traces_span_metrics_events_total`（`service_name`, `span_kind="SPAN_KIND_SERVER"`, `status_code="STATUS_CODE_ERROR"`, `url_full_path`, `exception_type`, `exception_message`）、`traces_span_metrics_{{calls_total,duration_milliseconds_bucket}}`、`http_server_requests_seconds_{{count,sum,max}}`（`container`, `uri`, `status`, `exception`）
    - **JVM / 连接池 / 线程池 / 客户端**：`jvm_memory_{{used,max}}_bytes{{area="heap"}}`、`jvm_gc_pause_seconds_{{count,sum,max}}`、`jvm_gc_overhead`、`jvm_threads_live_threads`、`hikaricp_connections_{{active,max,pending,timeout_total}}`、`hikaricp_connections_{{acquire,creation,usage}}_seconds_sum`、`tomcat_threads_{{busy_threads,config_max_threads}}`、`executor_{{active_threads,pool_max_threads,queued_tasks}}`、`lettuce_command_completion_seconds_{{count,sum,max}}`（标签 `container`, `pool`, `instance`）
    - **三方调用 / 支付 / 熔断 / 日志 / 定时任务**：`feign_client_{{requests_failures_total,response_code_total,response_error_total,requests_seconds}}`（`container`, `type`, `target`, `method`, `errorCode`, `errorMsg`, `success`）、`pay_result_finish_seconds_count`（`payType`, `status`）、`resilience4j_circuitbreaker_{{failure_rate,calls_total}}`、`hystrix_circuit_breaker_open`、`logback_events_total`、`error_log_total` / `warn_log_total`（`group="pay"/"distribution"`）、`app_xxl_job_{{trigger_count_total,execution_duration_milliseconds_count}}`（`app`, `code`）
    - **K8s Pod / 容器 / 节点 / 云网络**：`kube_deployment_status_replicas_{{ready,unavailable}}`、`kube_deployment_spec_replicas`、`kube_pod_container_status_{{running,ready,restarts_total,terminated_reason,last_terminated_reason,waiting_reason}}`、`container_memory_working_set_bytes` / `kube_pod_container_resource_limits`、`container_oom_events_total`、`container_cpu_usage_seconds_total`、`container_cpu_cfs_throttled_periods_total`（及 `:rate5m`）、`node_{{cpu_seconds_total,load1,memory_MemAvailable_bytes,filesystem_avail_bytes,network_receive_drop_total,network_transmit_drop_total}}`、`jdcloud_{{eip,nat,alb}}_*`
    - **MySQL**：`database:{{cpu,memory,disk,io}}:util`、`database:disk:usage`、`database:mysql:store:{{userdata,logdata,tmpspace}}`、`database:mysql:behind:master`、`database:mysql:{{qps,tps,slowlog:total}}`、`database:mysql:connect:{{util,running,total}}`、`database:long_transaction:{{count,level2}}`、`database:innodb:lock:row:{{wait,time}}`、`database:io:await`、`database:heartbeat:active`（标签 `alias`, `host`）
    - **OceanBase**：CPU `sum(rate(ob_sysstat{{stat_id="140013"}}[5m]))/sum(ob_sysstat{{stat_id="140005"}})/100`、`ob_clog_max_sync_delay_seconds`、`ob_memstore_{{active_bytes,freeze_trigger_bytes}}`、`ob_session_{{active_num,all_num}}`、`ob_disk_free_bytes`、`ob_compaction_{{is_error,is_suspended}}`（标签 `ob_cluster_name`, `tenant_name`, `svr_ip`）
    - **Redis**：`redis:proxy:{{net_in,net_out,cpu_util,memory_usage}}`（**带宽告警实际指标，单位 B/s，40/48 MiB/s 阈值**）、`redis:extend:cpu_util`（`role="master"`）、`redis:cluster:{{memory_usage,conn_usage,connected_clients,instantaneous_ops_per_sec,net_io_in_per_sec,net_io_out_per_sec,evicted_keys,slowlog_times,master_in_failover,proxy_in_failover,keyspace_hit_rate}}`（标签 `alias`, `host`）
    - **ES / MongoDB / Kafka / DTS / TiDB**：
      - ES：`es:instance:status`、`es:node:{{fs_used_percent_0_100,jvm_heap_used_percent,search_queue,search_rejected,write_queue,write_rejected,query_latency,index_latency}}`、`es:container:cpu:util`（`alias`）
      - MongoDB：`mongo:instance:{{cpu_percent,mem_percent,disk_percent,connection_percent,ha_flag,node_time_lag_to_primary,op_qps,globalLock_cq_total}}`（`alias`）
      - Kafka：`kafka:normalized:{{consumer_lag,consume_messages_per_second,produce_messages_per_second,cpu_percent,disk_percent,partitions_without_leader,under_replicated_partitions}}`（`alias`, `topic`, `consumergroup`）
      - DTS / TiDB：`dts:failure:{{delay,status}}`、`tidb:{{cpu,pv}}:util`（TiDB PD/存储容量另见数据源 `{TIDB_PROMETHEUS_DATASOURCE_UID}`：`pd_cluster_status`）
  - **独立监控 Prometheus 数据源（MQ / 阿里云网络，勿在主库空查）**：
    - **RocketMQ / 阿里云网络 / CDN**：`{CLOUDMONITOR_DATASOURCE_UID}`（`cloudmonitor_databases`）— `AliyunRocketmq_{{ConsumerLagLatencyPerGidTopic,ThrottledSendRequestsPerInstance,ThrottledReceiveRequestsPerInstance,SendDLQMessageCountPerGidTopic}}`（`rocketmq_name="pro"`, `instanceId="{DEFAULT_ROCKETMQ_INSTANCE_ID}"`）、`AliyunVpceip_*`、`AliyunPhysicalconnection_*`、`AliyunCdn_BPS`
    - **禁止查询**已停用的阿里云 SLS 遗留数据源 `EHpoVN5Ik`（其 Grafana 服务端 RAM 角色已无权限）；应用错误/警告/访问日志一律走下方火山引擎 TLS（`ve volclog`）。
  - **Istio 网关 TLS 数据源 UID**：上海 `{ISTIO_GATEWAY_SH_UID}`、北京 `{ISTIO_GATEWAY_BJ_UID}`
  - **生产 K8s 主集群 / 命名空间**：默认 `{DEFAULT_PROD_CLUSTER}` / `{DEFAULT_PROD_NAMESPACE}`（次集群 `prod-hk`、`prod-jd-golden`、`pro-aliyun-ai` 等；具体以 `cockpit app info` / `cockpit app cluster list` 为准）
  - **Cockpit CLI (`v1.2.2`, 严格只读子命令)**：
    - 应用与实例：`cockpit app info <app> --no-color -o json`（查 `Namespace` / `LogPath` / `RepoURL` / `TechStack`）、`cockpit app cluster list <app> --environment pro --no-color -o json`、`cockpit app rate-limit list <app> --cluster <cluster> --no-color -o json`、`cockpit service workload|pod list|describe`、`cockpit deploy release list --app <app>`
    - 告警与资源目录：`cockpit alert describe <alert-id> --no-color -o json`、`cockpit alert related --app <app> --no-color -o json`、`cockpit catalog domain|mq list --no-color -o json`（严禁执行 `feedback`/`restart`/`deploy`/`delete` 等写操作；如遇认证失效提示执行 `cockpit auth <ACCESS_TOKEN>`）
  - **火山引擎 TLS `pro-jd-sh-service` TopicId**：
    - `access`：`{TLS_ACCESS_TOPIC_ID}` | `info`：`{TLS_INFO_TOPIC_ID}` | `warn`：`{TLS_WARN_TOPIC_ID}` | `error`：`{TLS_ERROR_TOPIC_ID}`
    - **字段约定**：应用列名为 **`topic`**（不是 `app`），日志正文为 **`__content__`**；查样本一律用 SQL 聚合（如 `| select topic, substr(__content__, 1, 260) as msg, count(*) as cnt group by topic, msg order by cnt desc limit 10`）避免触发大结果报错。
  - **GitLab**：`GITLAB_HOST={DEFAULT_GITLAB_HOST} glab ...`（仅在本地仓库缺失或落后时按需查）
  - **阿里云 DMS**（仅当预检可用且涉及库表排查时使用）：`aliyun --profile {DEFAULT_ALIYUN_PROFILE} --region {DEFAULT_ALIYUN_REGION} dms-enterprise <action> --tid {DEFAULT_ALIYUN_DMS_TID}`

## 高效收敛要求（严格控时）
- 上方「已预采的一手线上快照」已拉齐当前 Pod/发布、核心 Prometheus 趋势和 TLS 计数。
- **优先直接基于预采快照做关联归因**；仅当存在关键证据缺口（如：需要查具体报错堆栈、告警规则定义、单条慢接口路径或对应本地代码行）时，才发起 **1–2 轮并行精准补查**，随后立即输出报告，切勿发散式地重复查询已有结论的维度。
- 若排查中发现**预检未覆盖的新工具异常**（认证失效/权限不足/MCP 异常/超时等），请在报告最末尾追加一行注释（预检已列出的工具无需重复输出，除非要补充本次告警专属影响）：
  `<!-- TOOL_ISSUES_JSON: [{{"tool": "工具名称", "tier": "core", "reason": "简短脱敏原因", "fix": "建议修复动作"}}] -->`

## 输出格式要求（直接输出以下 5 个三级标题，不要寒暄或重复粘贴原始卡片 JSON）
总字数控制在 2200 字以内，信息密度高、结论前置：

### 1. 现象与影响评估
- 简明量化发生了什么、持续时段与**当前最新状态**（仍在持续/已恢复及当前指标水位）、受影响接口或资源、实际业务影响范围。

### 2. 异常链路
- 用清晰箭头画出端到端故障传导链路（入口/上游 → 负责应用及具体接口/任务/类 → 下游依赖/MySQL/Redis/外部服务），标出故障引爆点与受波及环节。

### 3. 根因分析
- 给出核心根因结论并标注置信度（高/中/低），结合日志、指标、发布/变更或源码证据解释因果链；若存在待核实项明确列出。

### 4. 现阶段最快止血方案
- **立即止血（0-5 分钟）**：给出当前最快能止血/控损的具体动作（如回滚目标版本、限流/降级某接口、扩容/切流、停某任务/开关、联动 DBA/外部方执行具体动作）；若告警已自动恢复，改为「**当前必查复核项** + **复发时最快止血预案**」。
- **止血验证指标**：说明执行后看哪 1-2 个指标/日志即可确认止血生效。
- **后续根治建议**：1-2 条针对根因的短期修复建议。

### 5. 关键核验证据
- 用 3-6 条要点列出本次核验的关键一手数据（时间点、核心指标数值、错误日志/异常摘要、Pod/发布状态或代码路径）。
"""


class AgyDiagnosisRunner:
    """Invoke headless `agy --print` in read-only mode to produce deep SRE alert analysis."""

    def __init__(
        self,
        *,
        agy_binary: str = "agy",
        rere_dir: Path = DEFAULT_RERE_DIR,
        effort: str = DEFAULT_AGY_EFFORT,
        timeout_seconds: float = DEFAULT_DIAGNOSIS_TIMEOUT_SECONDS,
        extra_bins: list[str] | None = None,
    ):
        self.agy_binary = agy_binary
        self.rere_dir = rere_dir
        self.effort = effort
        self.timeout_seconds = timeout_seconds
        self.extra_bins = extra_bins or []

    def analyze(
        self,
        alert: AlertCard,
        matched_apps: list[dict[str, Any]],
        local_repos: dict[str, str],
        *,
        preflight_statuses: list[ToolStatus] | None = None,
        fast_context_markdown: str | None = None,
    ) -> DiagnosisResult:
        prompt = build_diagnosis_prompt(
            alert,
            matched_apps,
            local_repos,
            preflight_statuses=preflight_statuses,
            fast_context_markdown=fast_context_markdown,
        )
        cmd = [
            self.agy_binary,
            "--dangerously-skip-permissions",
            "--disable-slash-commands",
            "--output-format",
            "json",
            "--effort",
            self.effort,
            "--print-timeout",
            f"{int(self.timeout_seconds)}s",
            "--add-dir",
            str(ROOT),
            "-p",
            prompt,
        ]
        try:
            cwd = str(self.rere_dir) if self.rere_dir.is_dir() else str(ROOT)
        except OSError:
            cwd = str(ROOT)
        started = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds + 30.0,
                env=_subprocess_env([self.agy_binary, *self.extra_bins]),
            )
        except FileNotFoundError:
            return DiagnosisResult(
                ok=False,
                markdown="",
                duration_seconds=round(time.monotonic() - started, 2),
                error="未找到 agy 可执行文件",
            )
        except subprocess.TimeoutExpired:
            return DiagnosisResult(
                ok=False,
                markdown="",
                duration_seconds=round(time.monotonic() - started, 2),
                error=f"自动深度诊断超时（超过 {int(self.timeout_seconds)} 秒）",
            )
        except OSError:
            return DiagnosisResult(
                ok=False,
                markdown="",
                duration_seconds=round(time.monotonic() - started, 2),
                error="启动 agy 诊断进程失败",
            )

        elapsed = round(time.monotonic() - started, 2)
        payload = _parse_json_envelope(proc.stdout)
        if isinstance(payload, dict):
            response = str(payload.get("response") or "").strip()
            status = str(payload.get("status") or "").upper()
            conv_id = str(payload.get("conversation_id") or "").strip() or None
            duration = payload.get("duration_seconds")
            num_turns = payload.get("num_turns")
            if proc.returncode == 0 and response and (not status or status == "SUCCESS"):
                cleaned_md, runtime_issues = extract_runtime_tool_issues(response)
                return DiagnosisResult(
                    ok=True,
                    markdown=cleaned_md,
                    conversation_id=conv_id,
                    duration_seconds=round(float(duration), 2) if isinstance(duration, (int, float)) else elapsed,
                    num_turns=int(num_turns) if isinstance(num_turns, int) else None,
                    runtime_tool_issues=runtime_issues,
                )
            err_msg = str(payload.get("error") or status or f"exit={proc.returncode}")
            cleaned_md, runtime_issues = extract_runtime_tool_issues(response)
            return DiagnosisResult(
                ok=False,
                markdown=cleaned_md,
                conversation_id=conv_id,
                duration_seconds=elapsed,
                error=f"agy 诊断未成功（{_sanitize_error_line(err_msg)}）",
                runtime_tool_issues=runtime_issues,
            )

        # Fallback if agy printed plain text instead of JSON
        plain = (proc.stdout or "").strip()
        if proc.returncode == 0 and plain:
            cleaned_md, runtime_issues = extract_runtime_tool_issues(plain)
            return DiagnosisResult(
                ok=True,
                markdown=cleaned_md,
                duration_seconds=elapsed,
                runtime_tool_issues=runtime_issues,
            )

        detail = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
        return DiagnosisResult(
            ok=False,
            markdown="",
            duration_seconds=elapsed,
            error=f"agy 诊断失败（exit={proc.returncode}{f': {detail}' if detail else ''}）",
        )


class LarkNotifier:
    """Send Feishu direct messages via local `lark-cli` using bot identity."""

    def __init__(
        self,
        *,
        lark_cli_binary: str = "lark-cli",
        recipient_open_id: str = DEFAULT_RECIPIENT_OPEN_ID,
        timeout_seconds: float = 30.0,
    ):
        if not OPEN_ID_RE.fullmatch(recipient_open_id):
            raise ValueError("飞书收件人 open_id 格式无效")
        self.lark_cli_binary = lark_cli_binary
        self.recipient_open_id = recipient_open_id
        self.timeout_seconds = timeout_seconds

    def send_markdown(
        self,
        markdown: str,
        *,
        idempotency_key: str,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        if len(idempotency_key) > 50:
            raise ValueError("idempotency_key 长度不能超过 50")
        cmd = [
            self.lark_cli_binary,
            "im",
            "+messages-send",
            "--as",
            "bot",
            "--user-id",
            self.recipient_open_id,
            "--markdown",
            "-",
            "--idempotency-key",
            idempotency_key,
            "--format",
            "json",
        ]
        if dry_run:
            cmd.append("--dry-run")

        extra_env = {
            "LARK_CLI_NO_PROXY_WARN": "1",
            "LARKSUITE_CLI_NO_UPDATE_NOTIFIER": "1",
            "LARKSUITE_CLI_NO_SKILLS_NOTIFIER": "1",
        }
        try:
            proc = subprocess.run(
                cmd,
                input=markdown,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.lark_cli_binary], extra_env),
            )
        except FileNotFoundError:
            raise DeliveryError("未找到 lark-cli 可执行文件", uncertain=False) from None
        except subprocess.TimeoutExpired:
            raise DeliveryError("飞书消息发送超时，送达状态未知，请先在飞书核对", uncertain=True) from None
        except OSError:
            raise DeliveryError("执行 lark-cli 发送失败", uncertain=False) from None

        payload = _parse_json_envelope(proc.stdout) or _parse_json_envelope(proc.stderr)
        if proc.returncode != 0 or not isinstance(payload, dict) or payload.get("ok") is not True:
            err = payload.get("error") if isinstance(payload, dict) else None
            detail = ""
            if isinstance(err, dict):
                detail = " / ".join(str(err.get(k)) for k in ("type", "code", "message") if err.get(k))
            if not detail:
                safe = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
                detail = f"exit={proc.returncode}" + (f": {safe}" if safe else "")
            raise DeliveryError(f"飞书消息发送失败（{detail}）", uncertain=False)

        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        return {
            "ok": True,
            "dry_run": bool(payload.get("dry_run", dry_run)),
            "identity": payload.get("identity", "bot"),
            "message_id": data.get("message_id"),
            "chat_id": data.get("chat_id"),
            "create_time": data.get("create_time"),
        }


def normalize_wiki_node_token(token_or_url: str) -> str:
    raw = (token_or_url or "").strip()
    if not raw:
        raise ValueError("飞书知识库父节点不能为空")
    url_match = WIKI_URL_TOKEN_RE.search(raw)
    token = url_match.group(1) if url_match else raw
    if not WIKI_TOKEN_RE.fullmatch(token):
        raise ValueError("飞书知识库节点 token 或链接格式无效")
    return token


def extract_alert_date_and_year(alert: AlertCard) -> tuple[str, str]:
    for candidate in (alert.alert_time, alert.create_time):
        match = DATE_PREFIX_RE.search(candidate or "")
        if match:
            occurred_date = match.group(1)
            return occurred_date, occurred_date[:4]
    today = datetime.now(TIMEZONE).strftime("%Y-%m-%d")
    return today, today[:4]


def build_wiki_doc_title(alert: AlertCard, matched_apps: list[dict[str, Any]]) -> str:
    """Format Feishu Wiki report title as `{发生日期} {服务} {具体告警内容}`."""
    occurred_date, _year = extract_alert_date_and_year(alert)
    names = [str(m.get("name") or "").strip() for m in matched_apps if str(m.get("name") or "").strip()]
    if alert.service_name and alert.service_name in names:
        names = [alert.service_name, *[n for n in names if n != alert.service_name]]
    if not names:
        fallback = alert.service_name or (alert.candidate_apps[0] if alert.candidate_apps else "unknown")
        names = [fallback]
    if len(names) <= 2:
        service_part = ",".join(names)
    else:
        service_part = f"{names[0]},{names[1]}等{len(names)}个应用"
    alert_part = re.sub(r"\s+", " ", (alert.title or "线上告警").strip())
    title = f"{occurred_date} {service_part} {alert_part}"
    if len(title) > 160:
        title = title[:157].rstrip() + "..."
    return title


def sanitize_markdown_for_feishu_doc(markdown: str) -> str:
    """Clean local file:// links and raw XML-like prose tags for `lark-cli docs +create --doc-format markdown`."""
    cleaned_lines: list[str] = []
    in_code_fence = False
    for line in (markdown or "").replace("\r\n", "\n").splitlines():
        stripped = line.lstrip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            cleaned_lines.append(line)
            continue
        if in_code_fence:
            cleaned_lines.append(line)
            continue
        # Convert local IDE file:// hyperlinks into inline code labels so links don't break in Feishu Web.
        line = FILE_MD_LINK_RE.sub(r"`\1`", line)
        # Escape raw XML-like tags only outside inline code spans (`...`).
        parts = line.split("`")
        for idx in range(0, len(parts), 2):
            parts[idx] = XML_TAG_IN_MD_RE.sub(r"\<", parts[idx])
        cleaned_lines.append("`".join(parts))
    return "\n".join(cleaned_lines).strip()


def render_feishu_doc_markdown(
    alert: AlertCard,
    matched_apps: list[dict[str, Any]],
    diagnosis: DiagnosisResult,
    *,
    tool_issues: list[ToolStatus] | None = None,
) -> str:
    """Render structured Markdown body for Feishu Wiki Docx (title is passed via `--title`)."""
    issues = [item for item in (tool_issues or []) if not item.ok]
    state_label = "卡片显示已恢复（补做根因复盘）" if alert.is_recovered else "触发中"
    matched_desc = "、".join(
        f"`{_escape_inline(m['name'])}`" + (f"（{m['team']}）" if m.get("team") else "")
        for m in matched_apps
    )
    if alert.app_source == "service_fallback":
        matched_desc += "（由服务字段兜底匹配）"

    lines = [
        "## 告警概览",
        "",
        f"- **命中负责应用**：{matched_desc}",
        f"- **负责团队**：{_escape_inline(', '.join(alert.teams) or '-')}",
        f"- **告警等级 / 状态**：**{_escape_inline(alert.severity)}** | {state_label}",
        f"- **触发时间**：{_escape_inline(alert.alert_time)}",
        f"- **告警编号**：`{_escape_inline(alert.alert_code)}`",
    ]
    if alert.resource_type and alert.resource_target and alert.resource_type != "服务":
        resource_bit = f"{alert.resource_type}: `{_escape_inline(alert.resource_target)}`"
        if alert.instance_name:
            resource_bit += f"（实例 `{_escape_inline(alert.instance_name)}`）"
        lines.append(f"- **告警资源**：{resource_bit}")
    elif alert.instance_name:
        lines.append(f"- **实例名称**：`{_escape_inline(alert.instance_name)}`")
    if alert.metric_label and alert.metric_value:
        lines.append(f"- **告警指标**：{_escape_inline(alert.metric_label)} = `{_escape_inline(alert.metric_value)}`")
    links: list[str] = []
    if alert.detail_url:
        links.append(f"[Crane 告警详情]({alert.detail_url})")
    if alert.message_app_link:
        links.append(f"[原告警消息]({alert.message_app_link})")
    if links:
        lines.append(f"- **相关链接**：{' · '.join(links)}")
    if alert.summary:
        lines.append(f"- **告警摘要**：{sanitize_markdown_for_feishu_doc(alert.summary)}")

    if issues:
        lines.extend(["", "## 工具不可用提醒", ""])
        for item in issues:
            tier_tag = "[核心]" if item.tier == "core" else "[按需]"
            reason = _escape_inline(item.reason or "不可用")
            fix_bit = f"｜建议：{_escape_inline(item.fix)}" if item.fix else ""
            lines.append(f"- **{tier_tag} {_escape_inline(item.tool)}**：{reason}{fix_bit}")

    lines.extend(["", "## 诊断分析", ""])
    if diagnosis.ok and diagnosis.markdown.strip():
        lines.append(sanitize_markdown_for_feishu_doc(diagnosis.markdown))
    else:
        primary_app = matched_apps[0]["name"] if matched_apps else (alert.candidate_apps[0] if alert.candidate_apps else "-")
        lines.extend(
            [
                "### 自动深度诊断降级提醒",
                f"- **原因**：{_escape_inline(diagnosis.error or '自动分析未返回有效结果')}",
                "- **建议立即人工核查**：",
                "  1. 打开 Crane 告警详情确认最新指标与事件；",
                f"  2. 执行 `cockpit service pod list` / `cockpit service workload list` 检查 `{_escape_inline(primary_app)}` 实例状态与近期发布；",
                f"  3. 用 `ve volclog --profile default` 查询 `{_escape_inline(primary_app)}` 在 `{_escape_inline(alert.alert_time)}` 前后的 `error` / `access` 日志。",
            ]
        )

    lines.extend(["", "## 告警卡片时间线", ""])
    if alert.timeline:
        lines.extend(f"- {sanitize_markdown_for_feishu_doc(entry)}" for entry in alert.timeline)
    else:
        lines.append("- （无）")

    lines.extend(
        [
            "",
            "## 诊断元信息",
            "",
            f"- **报告生成时间**：{_now_iso()}",
            f"- **诊断状态**：`{'ok' if diagnosis.ok else 'fallback'}`",
            f"- **诊断耗时**：{f'{diagnosis.duration_seconds:.1f}s' if diagnosis.duration_seconds is not None else '-'}",
            f"- **诊断会话 ID**：`{diagnosis.conversation_id or '-'}`",
        ]
    )
    return "\n".join(lines).strip() + "\n"


class FeishuWikiPublisher:
    """Publish SRE alert diagnosis reports into a fixed Feishu Wiki root grouped by year."""

    def __init__(
        self,
        *,
        lark_cli_binary: str = "lark-cli",
        parent_node_token: str = DEFAULT_WIKI_PARENT_NODE_TOKEN,
        timeout_seconds: float = 45.0,
    ):
        self.lark_cli_binary = lark_cli_binary
        self.parent_node_token = normalize_wiki_node_token(parent_node_token)
        self.timeout_seconds = timeout_seconds
        self._root_cache: tuple[str, str] | None = None  # (space_id, root_node_token)

    def _run_lark(self, sub_args: list[str], *, stdin_text: str | None = None) -> dict[str, Any]:
        cmd = [self.lark_cli_binary, *sub_args]
        extra_env = {
            "LARK_CLI_NO_PROXY_WARN": "1",
            "LARKSUITE_CLI_NO_UPDATE_NOTIFIER": "1",
            "LARKSUITE_CLI_NO_SKILLS_NOTIFIER": "1",
        }
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_text,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.lark_cli_binary], extra_env),
            )
        except FileNotFoundError:
            raise WikiPublishError("未找到 lark-cli 可执行文件") from None
        except subprocess.TimeoutExpired:
            raise WikiPublishError("飞书知识库操作超时") from None
        except OSError:
            raise WikiPublishError("执行 lark-cli 飞书知识库命令失败") from None

        payload = _parse_json_envelope(proc.stdout) or _parse_json_envelope(proc.stderr)
        if proc.returncode != 0 or not isinstance(payload, dict) or payload.get("ok") is not True:
            err = payload.get("error") if isinstance(payload, dict) else None
            detail = ""
            if isinstance(err, dict):
                detail = " / ".join(str(err.get(k)) for k in ("type", "code", "message") if err.get(k))
            if not detail:
                safe = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
                detail = f"exit={proc.returncode}" + (f": {safe}" if safe else "")
            raise WikiPublishError(f"飞书知识库操作失败（{detail}）")
        return payload

    def resolve_root(self) -> tuple[str, str]:
        if self._root_cache is not None:
            return self._root_cache
        payload = self._run_lark(
            [
                "wiki",
                "+node-get",
                "--node-token",
                self.parent_node_token,
                "--as",
                "user",
                "--format",
                "json",
            ]
        )
        data = payload.get("data")
        if not isinstance(data, dict):
            raise WikiPublishError("无法解析飞书知识库父节点信息")
        space_id = str(data.get("space_id") or "").strip()
        node_token = str(data.get("node_token") or self.parent_node_token).strip()
        if not space_id or not node_token:
            raise WikiPublishError("飞书知识库父节点缺少 space_id 或 node_token")
        self._root_cache = (space_id, node_token)
        return self._root_cache

    def ensure_year_node(self, year: str, *, dry_run: bool = False) -> tuple[str | None, bool]:
        space_id, root_token = self.resolve_root()
        listed = self._run_lark(
            [
                "wiki",
                "+node-list",
                "--space-id",
                space_id,
                "--parent-node-token",
                root_token,
                "--as",
                "user",
                "--page-all",
                "--page-limit",
                "10",
                "--format",
                "json",
            ]
        )
        data = listed.get("data") if isinstance(listed.get("data"), dict) else {}
        nodes = data.get("nodes") if isinstance(data.get("nodes"), list) else []
        accepted_titles = {year, f"{year}年"}
        matched_exact: str | None = None
        matched_alias: str | None = None
        for node in nodes:
            if not isinstance(node, dict):
                continue
            title = str(node.get("title") or "").strip()
            token = str(node.get("node_token") or "").strip()
            if not token:
                continue
            if title == year:
                matched_exact = token
                break
            if title in accepted_titles and matched_alias is None:
                matched_alias = token
        if matched_exact or matched_alias:
            return matched_exact or matched_alias, False

        create_args = [
            "wiki",
            "+node-create",
            "--as",
            "user",
            "--space-id",
            space_id,
            "--parent-node-token",
            root_token,
            "--obj-type",
            "docx",
            "--title",
            year,
            "--format",
            "json",
        ]
        if dry_run:
            create_args.append("--dry-run")
            self._run_lark(create_args)
            return None, True

        created = self._run_lark(create_args)
        cdata = created.get("data") if isinstance(created.get("data"), dict) else {}
        node_obj = cdata.get("node") if isinstance(cdata.get("node"), dict) else cdata
        new_token = str(node_obj.get("node_token") or "").strip()
        if not new_token:
            raise WikiPublishError(f"创建年份节点 {year} 成功但未返回 node_token")
        return new_token, True

    def _resolve_wiki_url(self, document_id: str | None, fallback_url: str | None) -> tuple[str | None, str | None]:
        if not document_id:
            return fallback_url, None
        try:
            payload = self._run_lark(
                [
                    "wiki",
                    "+node-get",
                    "--node-token",
                    document_id,
                    "--as",
                    "user",
                    "--format",
                    "json",
                ]
            )
        except WikiPublishError:
            return fallback_url, None
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        node_token = str(data.get("node_token") or "").strip() or None
        if not node_token:
            return fallback_url, None
        host = urlparse(fallback_url or DEFAULT_WIKI_PARENT_URL).netloc or "atrenew.feishu.cn"
        return f"https://{host}/wiki/{node_token}", node_token

    def publish_report(
        self,
        alert: AlertCard,
        matched_apps: list[dict[str, Any]],
        diagnosis: DiagnosisResult,
        *,
        tool_issues: list[ToolStatus] | None = None,
        dry_run: bool = False,
    ) -> WikiDocResult:
        _occurred_date, year = extract_alert_date_and_year(alert)
        title = build_wiki_doc_title(alert, matched_apps)
        body = render_feishu_doc_markdown(
            alert,
            matched_apps,
            diagnosis,
            tool_issues=tool_issues,
        )
        try:
            year_node_token, year_created = self.ensure_year_node(year, dry_run=dry_run)
            target_parent = year_node_token or self.parent_node_token
            create_cmd = [
                "docs",
                "+create",
                "--as",
                "user",
                "--doc-format",
                "markdown",
                "--title",
                title,
                "--parent-token",
                target_parent,
                "--content",
                "-",
                "--format",
                "json",
            ]
            if dry_run:
                create_cmd.append("--dry-run")
            payload = self._run_lark(create_cmd, stdin_text=body)
        except WikiPublishError as exc:
            return WikiDocResult(
                ok=False,
                title=title,
                year=year,
                dry_run=dry_run,
                error=str(exc),
            )

        if dry_run:
            return WikiDocResult(
                ok=True,
                title=title,
                year=year,
                year_node_token=year_node_token,
                year_created=year_created,
                dry_run=True,
            )

        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        doc = data.get("document") if isinstance(data.get("document"), dict) else {}
        document_id = str(doc.get("document_id") or "").strip() or None
        raw_url = str(doc.get("url") or "").strip() or None
        raw_warnings = data.get("warnings")
        warnings = [str(w) for w in raw_warnings] if isinstance(raw_warnings, list) else []
        final_url, node_token = self._resolve_wiki_url(document_id, raw_url)
        return WikiDocResult(
            ok=True,
            title=title,
            year=year,
            url=final_url or raw_url,
            document_id=document_id,
            node_token=node_token,
            year_node_token=year_node_token,
            year_created=year_created,
            dry_run=False,
            warnings=warnings,
        )


def make_idempotency_key(alert: AlertCard, *, salt: str = "") -> str:
    seed = f"{alert.message_id}\n{alert.alert_code}\n{salt}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:24]
    return f"sre-alert-{digest}"


def _escape_inline(text: str) -> str:
    return text.replace("`", "'").replace("\n", " ").replace("\r", " ")


def _render_tool_issues_lines(tool_issues: list[ToolStatus]) -> list[str]:
    if not tool_issues:
        return []
    lines = [
        f"⚠️ **【工具不可用提醒】本次触发分析检测到 {len(tool_issues)} 项工具异常，可能影响核验完整度，请及时处理：**"
    ]
    for item in tool_issues:
        tier_tag = "[核心]" if item.tier == "core" else "[按需]"
        reason = _escape_inline(item.reason or "不可用")
        fix_bit = f"｜建议：{_escape_inline(item.fix)}" if item.fix else ""
        lines.append(f"- **{tier_tag} {_escape_inline(item.tool)}**：{reason}{fix_bit}")
    return lines


def _split_markdown_sections(markdown: str) -> list[tuple[str, str]]:
    """Split diagnosis markdown into (heading, body) pairs while ignoring fenced code blocks."""
    sections: list[tuple[str, str]] = []
    current_heading = ""
    buf: list[str] = []
    in_code_fence = False
    for raw_line in (markdown or "").replace("\r\n", "\n").splitlines():
        stripped = raw_line.lstrip()
        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            buf.append(raw_line)
            continue
        if not in_code_fence:
            heading_match = re.match(r"^#{2,4}\s+(.+?)\s*$", stripped)
            if heading_match:
                if current_heading or any(line.strip() for line in buf):
                    sections.append((current_heading, "\n".join(buf).strip()))
                current_heading = heading_match.group(1).strip()
                buf = []
                continue
        buf.append(raw_line)
    if current_heading or any(line.strip() for line in buf):
        sections.append((current_heading, "\n".join(buf).strip()))
    return sections


def _trim_sentence(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    clipped = text[:limit]
    for sep in ("。", "；", "\n", ";", ". "):
        idx = clipped.rfind(sep)
        if idx >= int(limit * 0.5):
            return clipped[: idx + (1 if sep in {"。", "；"} else 0)].rstrip() + "…"
    return clipped.rstrip() + "…"


def _condense_section(body: str, *, max_items: int = 2, max_chars: int = 420) -> str:
    """Condense a diagnosis markdown section into concise top-level bullets for Feishu DM."""
    cleaned = FILE_MD_LINK_RE.sub(r"`\1`", (body or "").strip())
    if not cleaned:
        return ""
    # Drop fenced code blocks from the brief DM summary (full diagrams live in the Feishu Wiki doc).
    lines_no_code: list[str] = []
    in_code_fence = False
    for line in cleaned.splitlines():
        if line.lstrip().startswith("```"):
            in_code_fence = not in_code_fence
            continue
        if not in_code_fence:
            lines_no_code.append(line)

    top_items: list[str] = []
    for raw_line in lines_no_code:
        stripped = raw_line.strip()
        if not stripped or stripped == "---":
            continue
        is_indented = len(raw_line) - len(raw_line.lstrip(" ")) >= 2
        if is_indented and top_items:
            # Skip verbose sub-bullets when we already have top-level summary items.
            continue
        if stripped.endswith(("：", ":")):
            # Skip lead-in header bullets whose content lives in indented sub-bullets.
            continue
        if stripped.startswith(("- ", "* ")):
            item_text = stripped
        elif re.match(r"^\d+\.\s+", stripped):
            item_text = "- " + re.sub(r"^\d+\.\s+", "", stripped)
        else:
            item_text = f"- {stripped}"
        top_items.append(item_text)
        if len(top_items) >= max_items:
            break

    if not top_items:
        return _trim_sentence(cleaned, max_chars)

    selected: list[str] = []
    total = 0
    for item in top_items:
        if selected and any(tag in item for tag in ("待核实项", "待进一步核实")):
            continue
        remaining = max_chars - total
        if len(item) > remaining:
            if selected:
                break
            selected.append(_trim_sentence(item, max(remaining, 140)))
            break
        selected.append(item)
        total += len(item) + 1
    return "\n".join(selected)


def extract_dm_brief_sections(
    markdown: str,
    *,
    include_mitigation: bool = False,
) -> dict[str, str]:
    """Extract concise Phenomenon & Root Cause (and optional Mitigation) sections for Feishu DM."""
    sections = _split_markdown_sections(markdown)
    result: dict[str, str] = {}
    for heading, body in sections:
        if not body:
            continue
        if "phenomenon" not in result and ("现象" in heading or "影响" in heading):
            result["phenomenon"] = _condense_section(body, max_items=2, max_chars=420)
        elif "root_cause" not in result and ("根因" in heading or "原因" in heading):
            result["root_cause"] = _condense_section(body, max_items=2, max_chars=420)
        elif include_mitigation and "mitigation" not in result and ("止血" in heading or "处置" in heading):
            result["mitigation"] = _condense_section(body, max_items=2, max_chars=420)
    if not result and (markdown or "").strip():
        result["fallback_excerpt"] = _condense_section(markdown, max_items=3, max_chars=600)
    return result


def render_feishu_markdown(
    alert: AlertCard,
    matched_apps: list[dict[str, Any]],
    diagnosis: DiagnosisResult,
    *,
    tool_issues: list[ToolStatus] | None = None,
    wiki_doc: WikiDocResult | None = None,
    archive_path: Path | None = None,
) -> str:
    issues = [item for item in (tool_issues or []) if not item.ok]
    sev_upper = alert.severity.upper()
    icon = "🚨" if sev_upper in {"FATAL", "CRITICAL", "P0", "P1"} else "⚠️"
    state_label = "已恢复（复盘）" if alert.is_recovered else "触发中"
    dup_label = " · 重复告警" if alert.is_duplicate_tag else ""
    tool_warn_badge = f" · ⚠️ {len(issues)} 项工具不可用" if issues else ""
    matched_desc = "、".join(
        f"`{_escape_inline(m['name'])}`" + (f"（{m['team']}）" if m.get("team") else "")
        for m in matched_apps
    )
    if alert.app_source == "service_fallback":
        matched_desc += "（服务字段兜底）"

    has_live_wiki_url = bool(wiki_doc is not None and wiki_doc.ok and wiki_doc.url)
    meta_parts = [
        f"**{_escape_inline(alert.severity)}**{dup_label}",
        state_label,
        _escape_inline(alert.alert_time),
    ]
    if alert.instance_name:
        meta_parts.append(f"实例 `{_escape_inline(alert.instance_name)}`")
    elif alert.resource_type and alert.resource_target and alert.resource_type != "服务":
        meta_parts.append(f"{alert.resource_type} `{_escape_inline(alert.resource_target)}`")

    links: list[str] = []
    if alert.detail_url:
        links.append(f"[Crane 详情]({alert.detail_url})")
    if alert.message_app_link:
        links.append(f"[原告警消息]({alert.message_app_link})")

    lines = [
        f"{icon} **【SRE 告警简报】{_escape_inline(alert.title)}**",
        f"- **应用**：{matched_desc}{tool_warn_badge}",
        f"- **概览**：{' · '.join(meta_parts)}" + (f" | {' · '.join(links)}" if links else ""),
    ]
    if has_live_wiki_url and wiki_doc is not None and wiki_doc.url:
        lines.append(
            f"- **完整报告**：📄 [{_escape_inline(wiki_doc.title)}]({wiki_doc.url})（点击查看链路 / 止血方案 / 证据）"
        )
    elif wiki_doc is not None and wiki_doc.ok and wiki_doc.dry_run:
        lines.append(f"- **完整报告（试跑预览）**：`{wiki_doc.year}/{_escape_inline(wiki_doc.title)}`")

    if issues:
        lines.append("")
        lines.extend(_render_tool_issues_lines(issues))

    lines.append("")
    lines.append("---")
    lines.append("")

    if diagnosis.ok and diagnosis.markdown.strip():
        brief = extract_dm_brief_sections(
            diagnosis.markdown,
            include_mitigation=not has_live_wiki_url,
        )
        if brief.get("phenomenon"):
            lines.extend(["**现象**", brief["phenomenon"], ""])
        if brief.get("root_cause"):
            lines.extend(["**根因**", brief["root_cause"], ""])
        if brief.get("mitigation"):
            lines.extend(["**现阶段最快止血方案**（未生成飞书文档，已附简版）", brief["mitigation"], ""])
        if brief.get("fallback_excerpt"):
            lines.extend(["**诊断摘要**", brief["fallback_excerpt"], ""])
        if has_live_wiki_url and wiki_doc is not None and wiki_doc.url:
            lines.append(f"👉 异常链路、最快止血方案与完整证据请查看：[打开飞书诊断文档]({wiki_doc.url})")
    else:
        primary_app = matched_apps[0]["name"] if matched_apps else (alert.candidate_apps[0] if alert.candidate_apps else "-")
        lines.extend(
            [
                "**自动深度诊断降级提醒**",
                f"- **原因**：{_escape_inline(diagnosis.error or '自动分析未返回有效结果')}",
                f"- **建议核查**：打开 Crane 详情，排查 `{_escape_inline(primary_app)}` 实例状态（`cockpit`）与 `{_escape_inline(alert.alert_time)}` 前后 TLS `error`/`access` 日志。",
            ]
        )

    footer_bits: list[str] = []
    if diagnosis.duration_seconds is not None:
        footer_bits.append(f"耗时 {diagnosis.duration_seconds:.1f}s")
    if diagnosis.conversation_id:
        footer_bits.append(f"会话 `{diagnosis.conversation_id}`")
    if archive_path is not None:
        try:
            rel = archive_path.relative_to(ROOT)
            footer_bits.append(f"本地归档 `{rel}`")
        except ValueError:
            footer_bits.append(f"本地归档 `{archive_path}`")
    if footer_bits:
        lines.extend(["", "---", " · ".join(footer_bits)])

    rendered = "\n".join(lines).strip()
    if len(rendered) > MAX_FEISHU_MARKDOWN_CHARS:
        suffix = "\n\n（消息超出飞书长度上限已截断，完整报告请查看飞书诊断文档或本地归档）"
        rendered = rendered[: MAX_FEISHU_MARKDOWN_CHARS - len(suffix)] + suffix
    return rendered


def render_archive_markdown(
    alert: AlertCard,
    matched_apps: list[dict[str, Any]],
    local_repos: dict[str, str],
    diagnosis: DiagnosisResult,
    *,
    tool_issues: list[ToolStatus] | None = None,
    wiki_doc: WikiDocResult | None = None,
) -> str:
    issues = [item for item in (tool_issues or []) if not item.ok]
    wiki_line = "-"
    if wiki_doc is not None:
        if wiki_doc.ok and wiki_doc.url:
            wiki_line = f"[{wiki_doc.title}]({wiki_doc.url})（`{wiki_doc.year}`）"
        elif wiki_doc.ok and wiki_doc.dry_run:
            wiki_line = f"`dry_run` (`{wiki_doc.year}/{wiki_doc.title}`)"
        else:
            wiki_line = f"失败（{wiki_doc.error or '未知错误'}）"
    lines = [
        f"# SRE 告警自动分析：{alert.title}",
        "",
        f"- **生成时间**：{_now_iso()}",
        f"- **告警编号**：`{alert.alert_code}`",
        f"- **飞书消息 ID**：`{alert.message_id}`（position: `{alert.message_position}`）",
        f"- **告警等级**：`{alert.severity}`",
        f"- **触发时间**：{alert.alert_time}",
        f"- **分析时卡片状态**：{'已恢复' if alert.is_recovered else '触发中'}",
        f"- **负责团队**：{', '.join(alert.teams) or '-'}",
        f"- **相关应用**：{', '.join(alert.related_apps) or '-'}（匹配来源：`{alert.app_source}`）",
        f"- **命中负责应用**：{', '.join(m['name'] for m in matched_apps) or '-'}",
        f"- **本地源码路径**：{json.dumps(local_repos, ensure_ascii=False)}",
        f"- **Crane 详情**：{alert.detail_url or '-'}",
        f"- **原告警链接**：{alert.message_app_link or '-'}",
        f"- **飞书知识库文档**：{wiki_line}",
        f"- **诊断状态**：`{'ok' if diagnosis.ok else 'fallback'}`"
        + (f"（{diagnosis.error}）" if diagnosis.error else ""),
        f"- **诊断耗时 / 会话**：{diagnosis.duration_seconds}s / `{diagnosis.conversation_id or '-'}`",
        f"- **不可用工具数**：{len(issues)}",
        "",
    ]
    if issues:
        lines.extend(["## 工具不可用提醒", ""])
        for item in issues:
            tier_tag = "[核心]" if item.tier == "core" else "[按需]"
            fix_bit = f"｜建议：{item.fix}" if item.fix else ""
            lines.append(f"- **{tier_tag} {item.tool}**（`{item.source}`）：{item.reason or '不可用'}{fix_bit}")
        lines.append("")
    lines.extend(
        [
            "## 告警摘要",
            "",
            alert.summary or "-",
            "",
            "## 诊断结论",
            "",
            diagnosis.markdown.strip() if diagnosis.markdown.strip() else f"（自动诊断降级：{diagnosis.error or '无内容'}）",
            "",
            "## 告警卡片时间线",
            "",
        ]
    )
    if alert.timeline:
        lines.extend(f"- {entry}" for entry in alert.timeline)
    else:
        lines.append("- （无）")
    lines.extend(["", "## 原始卡片内容", "", "```text", alert.raw_content.strip(), "```", ""])
    return "\n".join(lines)


def write_archive(
    alert: AlertCard,
    matched_apps: list[dict[str, Any]],
    local_repos: dict[str, str],
    diagnosis: DiagnosisResult,
    *,
    tool_issues: list[ToolStatus] | None = None,
    wiki_doc: WikiDocResult | None = None,
    archive_dir: Path = ARCHIVE_DIR,
    suffix: str = "",
) -> tuple[Path, Path]:
    now = datetime.now(TIMEZONE)
    day_dir = archive_dir / now.strftime("%Y-%m-%d")
    primary_app = matched_apps[0]["name"] if matched_apps else "unknown"
    safe_app = re.sub(r"[^A-Za-z0-9_.-]+", "_", primary_app)[:48]
    short_code = re.sub(r"[^A-Za-z0-9_-]+", "", alert.alert_code)[-16:] or alert.message_id[-12:]
    stem = f"{now.strftime('%H%M%S')}-{safe_app}-{short_code}{suffix}"
    md_path = day_dir / f"{stem}.md"
    json_path = day_dir / f"{stem}.json"

    issues = [item for item in (tool_issues or []) if not item.ok]
    md_content = render_archive_markdown(
        alert,
        matched_apps,
        local_repos,
        diagnosis,
        tool_issues=issues,
        wiki_doc=wiki_doc,
    )
    json_payload = {
        "schema": "sre_alert_analysis_v1",
        "generated_at": _now_iso(),
        "alert": alert.to_dict(),
        "matched_apps": matched_apps,
        "local_repos": local_repos,
        "tool_issues": [item.to_dict() for item in issues],
        "wiki_doc": wiki_doc.to_dict() if wiki_doc is not None else None,
        "diagnosis": diagnosis.to_dict(),
    }
    _atomic_write_text(md_path, md_content, mode=0o644)
    _atomic_write_text(json_path, json.dumps(json_payload, ensure_ascii=False, indent=2) + "\n", mode=0o644)
    return md_path, json_path


def load_state(state_file: Path = STATE_FILE) -> dict[str, Any]:
    if not state_file.is_file():
        return {}
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state: dict[str, Any], state_file: Path = STATE_FILE) -> None:
    _atomic_write_text(
        state_file,
        json.dumps(state, ensure_ascii=False, indent=2) + "\n",
        mode=0o600,
    )


def _prune_processed(processed: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    if len(processed) <= MAX_PROCESSED_HISTORY:
        return processed
    ordered = sorted(
        processed.items(),
        key=lambda item: str(item[1].get("processed_at") or ""),
    )
    return dict(ordered[-MAX_PROCESSED_HISTORY:])


def _log(event: str, **fields: Any) -> None:
    record = {"ts": _now_iso(), "event": event, **fields}
    print(json.dumps(record, ensure_ascii=False), flush=True)


class SreAlertMonitor:
    """Orchestrates Feishu group polling, cockpit filtering, diagnosis, archiving, and DM delivery."""

    def __init__(
        self,
        *,
        reader: LarkGroupReader,
        ownership: CockpitOwnershipResolver,
        diagnoser: AgyDiagnosisRunner | None,
        notifier: LarkNotifier | None,
        prober: ToolHealthProber | None = None,
        context_collector: FastContextCollector | None = None,
        wiki_publisher: FeishuWikiPublisher | None = None,
        state_file: Path = STATE_FILE,
        archive_dir: Path = ARCHIVE_DIR,
        rere_dir: Path = DEFAULT_RERE_DIR,
        alert_bot_app_id: str = DEFAULT_ALERT_BOT_APP_ID,
        alert_bot_name: str = DEFAULT_ALERT_BOT_NAME,
        page_size: int = DEFAULT_PAGE_SIZE,
        max_catchup_pages: int = DEFAULT_MAX_CATCHUP_PAGES,
        dry_run: bool = False,
        no_send: bool = False,
        no_wiki: bool = False,
        skip_diagnosis: bool = False,
        failure_alert_threshold: int = DEFAULT_CONSECUTIVE_FAILURE_ALERT_THRESHOLD,
        failure_alert_cooldown_seconds: int = DEFAULT_FAILURE_ALERT_COOLDOWN_SECONDS,
        ownership_alert_cooldown_seconds: int = DEFAULT_OWNERSHIP_ALERT_COOLDOWN_SECONDS,
    ):
        self.reader = reader
        self.ownership = ownership
        self.diagnoser = diagnoser
        self.notifier = notifier
        self.prober = prober
        self.context_collector = context_collector
        self.wiki_publisher = wiki_publisher
        self.state_file = state_file
        self.archive_dir = archive_dir
        self.rere_dir = rere_dir
        self.alert_bot_app_id = alert_bot_app_id
        self.alert_bot_name = alert_bot_name
        self.page_size = page_size
        self.max_catchup_pages = max_catchup_pages
        self.dry_run = dry_run
        self.no_send = no_send
        self.no_wiki = no_wiki
        self.skip_diagnosis = skip_diagnosis
        self.failure_alert_threshold = failure_alert_threshold
        self.failure_alert_cooldown_seconds = failure_alert_cooldown_seconds
        self.ownership_alert_cooldown_seconds = ownership_alert_cooldown_seconds

    def _default_state(self) -> dict[str, Any]:
        return {
            "schema": "sre_alert_monitor_state_v1",
            "chat_id": self.reader.chat_id,
            "initialized": False,
            "last_message_position": 0,
            "last_message_id": None,
            "last_poll_at": None,
            "last_analyzed_at": None,
            "consecutive_poll_failures": 0,
            "last_poll_error": None,
            "last_failure_notified_at": 0.0,
            "last_ownership_notified_at": 0.0,
            "last_stale_cockpit_notified_at": 0.0,
            "last_tool_issues": [],
            "owned_apps_count": self.ownership.cached_count,
            "processed_messages": {},
            "processed_alert_codes": {},
        }

    def _load_or_default_state(self) -> dict[str, Any]:
        loaded = load_state(self.state_file)
        base = self._default_state()
        base.update(loaded)
        if not isinstance(base.get("processed_messages"), dict):
            base["processed_messages"] = {}
        if not isinstance(base.get("processed_alert_codes"), dict):
            base["processed_alert_codes"] = {}
        return base

    def initialize_watermark(self) -> dict[str, Any]:
        """Set watermark to the newest message currently in the chat without analyzing history."""
        state = self._load_or_default_state()
        batch, _token, _has_more = self.reader.list_messages(page_size=20)
        latest_pos = 0
        latest_mid: str | None = None
        for msg in batch:
            pos = _parse_int(msg.get("message_position"))
            if pos is not None and pos > latest_pos:
                latest_pos = pos
                latest_mid = str(msg.get("message_id") or "").strip() or None
        if latest_mid is None and batch:
            latest_mid = str(batch[0].get("message_id") or "").strip() or None

        try:
            self.ownership.ensure_loaded(force=False)
        except OwnershipError as exc:
            _log("ownership_preload_warning", error=str(exc))

        state["initialized"] = True
        state["last_message_position"] = latest_pos
        state["last_message_id"] = latest_mid
        state["last_poll_at"] = _now_iso()
        state["consecutive_poll_failures"] = 0
        state["last_poll_error"] = None
        state["owned_apps_count"] = self.ownership.cached_count
        save_state(state, self.state_file)
        _log(
            "watermark_initialized",
            chat_id=self.reader.chat_id,
            last_message_position=latest_pos,
            last_message_id=latest_mid,
            owned_apps_count=self.ownership.cached_count,
        )
        return state

    def process_alert_card(
        self,
        alert: AlertCard,
        *,
        matched_apps: list[dict[str, Any]],
        archive_suffix: str = "",
        idempotency_salt: str = "",
    ) -> dict[str, Any]:
        """Run diagnosis, archive report, and send Feishu DM for a matched owned alert."""
        matched_names = [m["name"] for m in matched_apps]
        local_repos = find_local_repos(matched_names, self.rere_dir)
        _log(
            "owned_alert_matched",
            message_id=alert.message_id,
            alert_code=alert.alert_code,
            title=alert.title,
            severity=alert.severity,
            matched_apps=matched_names,
            is_recovered=alert.is_recovered,
            local_repos=local_repos,
        )

        preflight_statuses: list[ToolStatus] = []
        fast_context_md = ""
        fast_context_seconds: float | None = None

        need_probe = self.prober is not None
        need_context = (
            self.context_collector is not None
            and not self.skip_diagnosis
            and self.diagnoser is not None
        )
        if need_probe and need_context:
            assert self.prober is not None and self.context_collector is not None
            with ThreadPoolExecutor(max_workers=2) as pool:
                f_probe = pool.submit(self.prober.probe_all)
                f_ctx = pool.submit(self.context_collector.collect, alert, matched_apps, local_repos)
                preflight_statuses = f_probe.result()
                fast_context_md, fast_context_seconds = f_ctx.result()
        elif need_probe and self.prober is not None:
            preflight_statuses = self.prober.probe_all()
        elif need_context and self.context_collector is not None:
            fast_context_md, fast_context_seconds = self.context_collector.collect(
                alert, matched_apps, local_repos
            )

        if preflight_statuses:
            preflight_bad = [s for s in preflight_statuses if not s.ok]
            if preflight_bad:
                _log(
                    "tool_preflight_issues",
                    message_id=alert.message_id,
                    alert_code=alert.alert_code,
                    issues=[{"tool": s.tool, "tier": s.tier, "reason": s.reason} for s in preflight_bad],
                )
        if fast_context_seconds is not None:
            _log(
                "fast_context_collected",
                message_id=alert.message_id,
                alert_code=alert.alert_code,
                duration_seconds=fast_context_seconds,
                chars=len(fast_context_md),
            )

        if self.skip_diagnosis or self.diagnoser is None:
            diagnosis = DiagnosisResult(
                ok=False,
                markdown="",
                duration_seconds=0.0,
                error="已跳过自动深度诊断（--skip-diagnosis）",
                engine="skipped",
            )
        elif preflight_statuses or fast_context_md:
            analyze_kwargs: dict[str, Any] = {}
            if preflight_statuses:
                analyze_kwargs["preflight_statuses"] = preflight_statuses
            if fast_context_md:
                analyze_kwargs["fast_context_markdown"] = fast_context_md
            diagnosis = self.diagnoser.analyze(
                alert,
                matched_apps,
                local_repos,
                **analyze_kwargs,
            )
        else:
            diagnosis = self.diagnoser.analyze(alert, matched_apps, local_repos)

        extra_issues: list[ToolStatus] = []
        ownership_err = getattr(self.ownership, "last_error", None)
        ownership_fix = getattr(self.ownership, "last_error_fix", None)
        if ownership_err:
            extra_issues.append(
                ToolStatus(
                    tool="Cockpit (Crane 应用清单刷新)",
                    ok=False,
                    tier="core",
                    reason=f"刷新失败，当前回退使用旧缓存（{ownership_err}）",
                    fix=ownership_fix or "确认内网/VPN 连通，并执行 `cockpit cluster list` 核验（认证失效时执行 `cockpit auth <ACCESS_TOKEN>`）",
                    source="ownership",
                )
            )
        if not diagnosis.ok and diagnosis.engine != "skipped":
            extra_issues.append(
                ToolStatus(
                    tool="深度诊断引擎 (agy)",
                    ok=False,
                    tier="core",
                    reason=diagnosis.error or "深度诊断执行失败",
                    fix="检查 `~/.local/bin/agy` 登录态、代理或网络连通性",
                    source="runtime",
                )
            )
        tool_issues = merge_tool_issues(
            preflight_statuses,
            extra_issues,
            diagnosis.runtime_tool_issues,
        )

        wiki_doc: WikiDocResult | None = None
        if not self.no_wiki and self.wiki_publisher is not None:
            wiki_doc = self.wiki_publisher.publish_report(
                alert,
                matched_apps,
                diagnosis,
                tool_issues=tool_issues,
                dry_run=self.dry_run,
            )
            if wiki_doc.ok:
                _log(
                    "wiki_doc_published",
                    message_id=alert.message_id,
                    alert_code=alert.alert_code,
                    year=wiki_doc.year,
                    year_created=wiki_doc.year_created,
                    title=wiki_doc.title,
                    url=wiki_doc.url,
                    dry_run=wiki_doc.dry_run,
                )
            else:
                _log(
                    "wiki_doc_publish_failed",
                    message_id=alert.message_id,
                    alert_code=alert.alert_code,
                    title=wiki_doc.title,
                    error=wiki_doc.error,
                )
                tool_issues = merge_tool_issues(
                    tool_issues,
                    [
                        ToolStatus(
                            tool="飞书知识库文档 (lark-cli wiki/docs)",
                            ok=False,
                            tier="core",
                            reason=wiki_doc.error or "创建飞书知识库文档失败",
                            fix="检查 lark-cli user 登录态（lark-cli auth status）与目标知识库编辑权限",
                            source="runtime",
                        )
                    ],
                )

        suffix = f"{archive_suffix}-preview" if self.dry_run else archive_suffix
        md_path, json_path = write_archive(
            alert,
            matched_apps,
            local_repos,
            diagnosis,
            tool_issues=tool_issues,
            wiki_doc=wiki_doc,
            archive_dir=self.archive_dir,
            suffix=suffix,
        )
        feishu_markdown = render_feishu_markdown(
            alert,
            matched_apps,
            diagnosis,
            tool_issues=tool_issues,
            wiki_doc=wiki_doc,
            archive_path=md_path,
        )

        result: dict[str, Any] = {
            "message_id": alert.message_id,
            "alert_code": alert.alert_code,
            "title": alert.title,
            "severity": alert.severity,
            "matched_apps": matched_names,
            "diagnosis_ok": diagnosis.ok,
            "diagnosis_error": diagnosis.error,
            "tool_issues": [item.to_dict() for item in tool_issues],
            "wiki_doc": wiki_doc.to_dict() if wiki_doc is not None else None,
            "conversation_id": diagnosis.conversation_id,
            "duration_seconds": diagnosis.duration_seconds,
            "archive_md": str(md_path),
            "archive_json": str(json_path),
            "feishu_markdown": feishu_markdown,
            "delivery_status": "skipped_no_send",
            "delivery_message_id": None,
            "delivery_error": None,
        }

        if self.no_send or self.notifier is None:
            return result

        idem_key = make_idempotency_key(alert, salt=idempotency_salt)
        max_attempts = 1 if self.dry_run else 2
        for attempt in range(max_attempts):
            try:
                sent = self.notifier.send_markdown(
                    feishu_markdown,
                    idempotency_key=idem_key,
                    dry_run=self.dry_run,
                )
                result["delivery_status"] = "dry_run" if self.dry_run else "sent"
                result["delivery_message_id"] = sent.get("message_id")
                result["delivery_error"] = None
                break
            except DeliveryError as exc:
                result["delivery_status"] = "delivery_unknown" if exc.uncertain else "failed"
                result["delivery_error"] = str(exc)
                if exc.uncertain or attempt + 1 >= max_attempts:
                    break
                time.sleep(3.0)

        _log(
            "owned_alert_completed",
            message_id=alert.message_id,
            alert_code=alert.alert_code,
            matched_apps=matched_names,
            diagnosis_ok=diagnosis.ok,
            tool_issues_count=len(tool_issues),
            delivery_status=result["delivery_status"],
            delivery_message_id=result["delivery_message_id"],
            delivery_error=result["delivery_error"],
            archive_md=str(md_path),
        )
        return result

    def _maybe_notify_ownership_failure(
        self,
        state: dict[str, Any],
        alert: AlertCard,
        error_text: str,
        *,
        fix_text: str | None = None,
    ) -> None:
        if self.no_send or self.dry_run or self.notifier is None:
            return
        now_ts = time.time()
        last_notified = float(state.get("last_ownership_notified_at") or 0.0)
        if now_ts - last_notified < self.ownership_alert_cooldown_seconds:
            return
        apps_text = "、".join(f"`{_escape_inline(a)}`" for a in alert.candidate_apps) or "-"
        link_bit = f" | [Crane 告警详情]({alert.detail_url})" if alert.detail_url else ""
        suggested_fix = fix_text or "确认公司内网/VPN 连通后运行 `cockpit cluster list` 核验，认证失效时执行 `cockpit auth <ACCESS_TOKEN>`。"
        markdown = "\n".join(
            [
                "⚠️ **【SRE 告警工具不可用提醒】Cockpit 无法校验应用归属**",
                f"- **受阻告警**：{_escape_inline(alert.title)}（等级 `{_escape_inline(alert.severity)}`）",
                f"- **相关应用**：{apps_text}",
                f"- **告警编号**：`{_escape_inline(alert.alert_code)}`{link_bit}",
                f"- **工具异常**：`Cockpit (Crane)` — {_escape_inline(error_text)}",
                "- **当前处理**：已暂停推进水位线，待 `cockpit` 恢复可用后将自动重试该告警分析。",
                f"- **建议修复**：{_escape_inline(suggested_fix)}",
            ]
        )
        bucket = int(now_ts // max(1, self.ownership_alert_cooldown_seconds))
        idem = f"sre-cockpit-err-{bucket}"
        try:
            self.notifier.send_markdown(markdown, idempotency_key=idem, dry_run=False)
            state["last_ownership_notified_at"] = now_ts
            _log("ownership_tool_alert_sent", alert_code=alert.alert_code)
        except DeliveryError as exc:
            _log("ownership_tool_alert_failed", error=str(exc))

    def _maybe_notify_stale_cockpit(
        self,
        state: dict[str, Any],
        error_text: str,
        *,
        error_kind: str | None = None,
        fix_text: str | None = None,
    ) -> None:
        if self.no_send or self.dry_run or self.notifier is None:
            return
        # When the Mac is simply off corporate intranet/VPN during off-hours and a valid local cache exists,
        # avoid waking the user with misleading re-login alerts for non-owned alerts (owned alerts still surface
        # the exact tool-unavailable banner at the top of the diagnosis DM).
        if error_kind == "network":
            _log(
                "cockpit_refresh_offline_using_cache",
                cached_count=self.ownership.cached_count,
                error=error_text,
            )
            return
        now_ts = time.time()
        last_notified = float(state.get("last_stale_cockpit_notified_at") or 0.0)
        if now_ts - last_notified < self.failure_alert_cooldown_seconds:
            return
        suggested_fix = fix_text or "运行 `cockpit cluster list` 核验 Crane 状态，认证失效时执行 `cockpit auth <ACCESS_TOKEN>`。"
        markdown = "\n".join(
            [
                "⚠️ **【SRE 告警工具异常提醒】Cockpit 应用清单刷新失败**",
                f"- **工具异常**：`Cockpit (Crane)` — {_escape_inline(error_text)}",
                f"- **当前影响**：暂时沿用本地缓存（{self.ownership.cached_count} 个应用）做归属判断，新增或转交的应用可能无法及时识别，且深度诊断时无法查实时 Pod/发布状态。",
                f"- **建议修复**：{_escape_inline(suggested_fix)}",
            ]
        )
        bucket = int(now_ts // max(1, self.failure_alert_cooldown_seconds))
        idem = f"sre-cockpit-stale-{bucket}"
        try:
            self.notifier.send_markdown(markdown, idempotency_key=idem, dry_run=False)
            state["last_stale_cockpit_notified_at"] = now_ts
            _log("stale_cockpit_alert_sent", error_kind=error_kind or "other")
        except DeliveryError as exc:
            _log("stale_cockpit_alert_failed", error=str(exc))

    def _maybe_notify_poll_failure(self, state: dict[str, Any], error_text: str) -> None:
        if self.no_send or self.dry_run or self.notifier is None:
            return
        failures = int(state.get("consecutive_poll_failures") or 0)
        if failures < self.failure_alert_threshold:
            return
        now_ts = time.time()
        last_notified = float(state.get("last_failure_notified_at") or 0.0)
        if now_ts - last_notified < self.failure_alert_cooldown_seconds:
            return
        markdown = "\n".join(
            [
                "⚠️ **【SRE 告警监听异常提醒】**",
                f"- **监听群**：`{DEFAULT_CHAT_NAME}`（`{self.reader.chat_id}`）",
                f"- **连续失败次数**：{failures} 次",
                f"- **最近错误**：{_escape_inline(error_text)}",
                "- **建议处理**：检查本机网络或运行 `lark-cli auth status` 确认飞书用户身份是否有效。",
            ]
        )
        idem = f"sre-health-{int(now_ts // self.failure_alert_cooldown_seconds)}"
        try:
            self.notifier.send_markdown(markdown, idempotency_key=idem, dry_run=False)
            state["last_failure_notified_at"] = now_ts
            _log("health_alert_sent", failures=failures)
        except DeliveryError as exc:
            _log("health_alert_failed", error=str(exc))

    def poll_once(self) -> dict[str, Any]:
        """Run one poll iteration; returns a compact structured summary."""
        state = self._load_or_default_state()
        if not state.get("initialized"):
            try:
                initialized = self.initialize_watermark()
            except PollError as exc:
                state["consecutive_poll_failures"] = int(state.get("consecutive_poll_failures") or 0) + 1
                state["last_poll_error"] = str(exc)
                state["last_poll_at"] = _now_iso()
                self._maybe_notify_poll_failure(state, str(exc))
                save_state(state, self.state_file)
                _log("poll_error", phase="init", error=str(exc), failures=state["consecutive_poll_failures"])
                return {"action": "init_failed", "error": str(exc)}
            return {
                "action": "initialized",
                "last_message_position": initialized["last_message_position"],
                "last_message_id": initialized["last_message_id"],
            }

        after_pos = int(state.get("last_message_position") or 0)
        seen_ids = set(state.get("processed_messages", {}).keys())
        if state.get("last_message_id"):
            seen_ids.add(str(state["last_message_id"]))

        try:
            new_messages = self.reader.fetch_new_messages(
                after_position=after_pos,
                seen_message_ids=seen_ids,
                page_size=self.page_size,
                max_pages=self.max_catchup_pages,
            )
        except PollError as exc:
            state["consecutive_poll_failures"] = int(state.get("consecutive_poll_failures") or 0) + 1
            state["last_poll_error"] = str(exc)
            state["last_poll_at"] = _now_iso()
            self._maybe_notify_poll_failure(state, str(exc))
            save_state(state, self.state_file)
            _log("poll_error", phase="fetch", error=str(exc), failures=state["consecutive_poll_failures"])
            return {"action": "poll_failed", "error": str(exc)}

        state["consecutive_poll_failures"] = 0
        state["last_poll_error"] = None
        state["last_poll_at"] = _now_iso()

        processed_messages: dict[str, dict[str, Any]] = state["processed_messages"]
        processed_codes: dict[str, dict[str, Any]] = state["processed_alert_codes"]

        stats = {
            "action": "polled",
            "fetched": len(new_messages),
            "ignored_non_alert": 0,
            "skipped_duplicate": 0,
            "skipped_not_owned": 0,
            "analyzed": 0,
            "results": [],
        }

        for msg in new_messages:
            mid = str(msg.get("message_id") or "").strip()
            pos = _parse_int(msg.get("message_position"))
            alert = parse_alert_card(
                msg,
                alert_bot_app_id=self.alert_bot_app_id,
                alert_bot_name=self.alert_bot_name,
            )
            if alert is None:
                stats["ignored_non_alert"] += 1
                self._advance_watermark(state, pos, mid)
                continue

            if mid in processed_messages or alert.alert_code in processed_codes:
                stats["skipped_duplicate"] += 1
                self._advance_watermark(state, pos, mid)
                continue

            if not alert.candidate_apps:
                stats["skipped_not_owned"] += 1
                _log(
                    "alert_skipped_no_app",
                    message_id=alert.message_id,
                    alert_code=alert.alert_code,
                    title=alert.title,
                )
                self._advance_watermark(state, pos, mid)
                continue

            try:
                matched_apps = self.ownership.match_owned_apps(alert.candidate_apps)
                state["owned_apps_count"] = self.ownership.cached_count
            except OwnershipError as exc:
                # Do NOT advance past this alert card; notify user and retry on next poll once cockpit recovers.
                state["last_poll_error"] = str(exc)
                state["last_tool_issues"] = [
                    {
                        "tool": "Cockpit (Crane)",
                        "tier": "core",
                        "reason": str(exc),
                        "source": "ownership",
                    }
                ]
                self._maybe_notify_ownership_failure(state, alert, str(exc), fix_text=exc.fix)
                save_state(state, self.state_file)
                _log(
                    "ownership_check_failed",
                    message_id=alert.message_id,
                    alert_code=alert.alert_code,
                    candidate_apps=alert.candidate_apps,
                    error=str(exc),
                )
                stats["action"] = "ownership_failed"
                stats["error"] = str(exc)
                return stats

            if not matched_apps:
                stale_err = getattr(self.ownership, "last_error", None)
                if stale_err:
                    self._maybe_notify_stale_cockpit(
                        state,
                        stale_err,
                        error_kind=getattr(self.ownership, "last_error_kind", None),
                        fix_text=getattr(self.ownership, "last_error_fix", None),
                    )
                stats["skipped_not_owned"] += 1
                _log(
                    "alert_skipped_not_owned",
                    message_id=alert.message_id,
                    alert_code=alert.alert_code,
                    title=alert.title,
                    candidate_apps=alert.candidate_apps,
                )
                self._advance_watermark(state, pos, mid)
                continue

            outcome = self.process_alert_card(alert, matched_apps=matched_apps)
            stats["analyzed"] += 1
            stats["results"].append(outcome)

            record = {
                "processed_at": _now_iso(),
                "alert_code": alert.alert_code,
                "message_id": alert.message_id,
                "title": alert.title,
                "matched_apps": outcome["matched_apps"],
                "diagnosis_ok": outcome["diagnosis_ok"],
                "tool_issues_count": len(outcome.get("tool_issues") or []),
                "wiki_doc_url": (outcome.get("wiki_doc") or {}).get("url"),
                "wiki_doc_title": (outcome.get("wiki_doc") or {}).get("title"),
                "delivery_status": outcome["delivery_status"],
                "archive_md": outcome["archive_md"],
            }
            processed_messages[alert.message_id] = record
            processed_codes[alert.alert_code] = record
            state["processed_messages"] = _prune_processed(processed_messages)
            state["processed_alert_codes"] = _prune_processed(processed_codes)
            state["last_analyzed_at"] = record["processed_at"]
            state["last_tool_issues"] = [
                {"tool": i["tool"], "tier": i["tier"], "reason": i["reason"], "source": i["source"]}
                for i in (outcome.get("tool_issues") or [])
            ]
            self._advance_watermark(state, pos, mid)

        save_state(state, self.state_file)
        return stats

    def _advance_watermark(self, state: dict[str, Any], pos: int | None, mid: str) -> None:
        if pos is not None and pos > int(state.get("last_message_position") or 0):
            state["last_message_position"] = pos
            if mid:
                state["last_message_id"] = mid
        elif mid and not state.get("last_message_id"):
            state["last_message_id"] = mid
        save_state(state, self.state_file)

    def replay_alert(
        self,
        *,
        message_id: str | None = None,
        latest_owned: bool = False,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Replay one historical alert card without mutating the daemon's live watermark."""
        messages, _token, _has_more = self.reader.list_messages(page_size=page_size)
        target_alert: AlertCard | None = None
        matched_apps: list[dict[str, Any]] = []

        if message_id:
            for msg in messages:
                if str(msg.get("message_id") or "").strip() != message_id:
                    continue
                target_alert = parse_alert_card(
                    msg,
                    alert_bot_app_id=self.alert_bot_app_id,
                    alert_bot_name=self.alert_bot_name,
                )
                if target_alert is None:
                    raise MonitorError(f"消息 {message_id} 不是有效的技术工程平台告警卡片")
                matched_apps = self.ownership.match_owned_apps(target_alert.candidate_apps)
                break
            if target_alert is None:
                raise MonitorError(f"在最近 {len(messages)} 条群消息中未找到 message_id={message_id}")
        elif latest_owned:
            for msg in messages:
                card = parse_alert_card(
                    msg,
                    alert_bot_app_id=self.alert_bot_app_id,
                    alert_bot_name=self.alert_bot_name,
                )
                if card is None or not card.candidate_apps:
                    continue
                hits = self.ownership.match_owned_apps(card.candidate_apps)
                if hits:
                    target_alert = card
                    matched_apps = hits
                    break
            if target_alert is None:
                raise MonitorError(f"最近 {len(messages)} 条群消息中未命中本人负责应用的告警卡片")
        else:
            raise ValueError("必须指定 message_id 或 latest_owned=True")

        if not matched_apps:
            return {
                "action": "replay_not_owned",
                "message_id": target_alert.message_id,
                "alert_code": target_alert.alert_code,
                "title": target_alert.title,
                "candidate_apps": target_alert.candidate_apps,
                "matched_apps": [],
            }

        outcome = self.process_alert_card(
            target_alert,
            matched_apps=matched_apps,
            archive_suffix="-replay",
            idempotency_salt=_now_iso(),
        )
        return {"action": "replayed", **outcome}


def _resolve_binary(explicit: str | None, name: str) -> str:
    if explicit:
        return explicit
    return shutil.which(name) or name


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--daemon", action="store_true", help="常驻循环监听（默认每 30 秒轮询一次）")
    mode.add_argument("--once", action="store_true", help="仅执行一轮轮询并退出")
    mode.add_argument("--init-watermark", action="store_true", help="将水位线初始化到群内最新消息后退出")
    mode.add_argument("--replay-message-id", help="回放指定飞书 message_id 告警卡片（不改动常驻水位线）")
    mode.add_argument(
        "--replay-latest-owned",
        action="store_true",
        help="回放最近 50 条消息中最新一条命中本人负责应用的告警卡片（不改动常驻水位线）",
    )
    mode.add_argument(
        "--check-tools",
        action="store_true",
        help="立即执行一次只读诊断工具可用性探针检查并输出 JSON",
    )

    parser.add_argument("--chat-id", default=DEFAULT_CHAT_ID, help="监听的飞书群 chat_id")
    parser.add_argument("--recipient", default=DEFAULT_RECIPIENT_OPEN_ID, help="飞书私聊收件人 open_id")
    parser.add_argument("--wiki-parent", default=DEFAULT_WIKI_PARENT_URL, help="归档报告的飞书知识库父节点 URL 或 node_token")
    parser.add_argument("--no-wiki", action="store_true", help="跳过生成飞书知识库文档")
    parser.add_argument("--poll-interval", type=int, default=DEFAULT_POLL_INTERVAL_SECONDS, help="轮询间隔（秒）")
    parser.add_argument("--owned-apps-ttl", type=int, default=DEFAULT_OWNED_APPS_TTL_SECONDS, help="cockpit 应用缓存有效期（秒）")
    parser.add_argument("--diagnosis-timeout", type=int, default=DEFAULT_DIAGNOSIS_TIMEOUT_SECONDS, help="单次 agy 深度诊断超时（秒）")
    parser.add_argument("--effort", default=DEFAULT_AGY_EFFORT, choices=["low", "medium", "high", "xhigh", "max"], help="agy 推理深度")
    parser.add_argument("--rere-dir", default=str(DEFAULT_RERE_DIR), help="本地业务代码根目录")
    parser.add_argument("--mcp-config", default=str(DEFAULT_MCP_CONFIG), help="Grafana MCP 配置文件路径")
    parser.add_argument("--lark-cli", help="lark-cli 可执行文件路径")
    parser.add_argument("--cockpit", help="cockpit 可执行文件路径")
    parser.add_argument("--agy", help="agy 可执行文件路径")
    parser.add_argument("--ve", help="ve 可执行文件路径")
    parser.add_argument("--aliyun", help="aliyun 可执行文件路径")
    parser.add_argument("--glab", help="glab 可执行文件路径")
    parser.add_argument("--dry-run", action="store_true", help="执行 lark-cli --dry-run，不实际发送飞书消息")
    parser.add_argument("--no-send", action="store_true", help="仅分析与归档，不发送飞书消息")
    parser.add_argument("--skip-diagnosis", action="store_true", help="跳过 agy 深度诊断，直接走降级模板")
    parser.add_argument("--print-message", action="store_true", help="将渲染后的飞书消息输出到 stderr")
    return parser


def _run_daemon_loop(monitor: SreAlertMonitor, *, poll_interval: int, runtime_dir: Path = RUNTIME_DIR) -> int:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    lock_path = runtime_dir / "daemon.lock"
    stop_requested = False

    def _handle_signal(signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True
        _log("signal_received", signum=signum)

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    with lock_path.open("w", encoding="utf-8") as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            _log("already_running", lock_path=str(lock_path))
            return 0

        _log(
            "daemon_started",
            chat_id=monitor.reader.chat_id,
            poll_interval=poll_interval,
            dry_run=monitor.dry_run,
            no_send=monitor.no_send,
        )
        while not stop_requested:
            try:
                summary = monitor.poll_once()
                if summary.get("action") != "polled" or summary.get("fetched", 0) > 0:
                    compact = {k: v for k, v in summary.items() if k != "results"}
                    _log("poll_cycle", **compact)
            except Exception as exc:  # pragma: no cover - defensive daemon guard
                _log("unexpected_poll_exception", error=_sanitize_error_line(str(exc)))

            sleep_until = time.monotonic() + max(1, poll_interval)
            while not stop_requested and time.monotonic() < sleep_until:
                time.sleep(min(1.0, max(0.0, sleep_until - time.monotonic())))

        _log("daemon_stopped")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    lark_bin = _resolve_binary(args.lark_cli, "lark-cli")
    cockpit_bin = _resolve_binary(args.cockpit, "cockpit")
    agy_bin = _resolve_binary(args.agy, "agy")
    ve_bin = _resolve_binary(args.ve, "ve")
    aliyun_bin = _resolve_binary(args.aliyun, "aliyun")
    glab_bin = _resolve_binary(args.glab, "glab")
    rere_path = Path(args.rere_dir).expanduser()
    mcp_config_path = Path(args.mcp_config).expanduser()

    try:
        wiki_parent_token = None if args.no_wiki else normalize_wiki_node_token(args.wiki_parent)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    prober = ToolHealthProber(
        cockpit_binary=cockpit_bin,
        ve_binary=ve_bin,
        aliyun_binary=aliyun_bin,
        glab_binary=glab_bin,
        agy_binary=agy_bin,
        lark_cli_binary=lark_bin,
        wiki_parent_node_token=wiki_parent_token,
        rere_dir=rere_path,
        mcp_config_path=mcp_config_path,
    )

    if args.check_tools:
        statuses = prober.probe_all()
        unavailable = [s for s in statuses if not s.ok]
        report = {
            "ok": not unavailable,
            "checked_at": _now_iso(),
            "total": len(statuses),
            "unavailable_count": len(unavailable),
            "tools": [s.to_dict() for s in statuses],
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if not unavailable else 2

    try:
        reader = LarkGroupReader(lark_cli_binary=lark_bin, chat_id=args.chat_id)
        notifier = (
            None
            if args.no_send
            else LarkNotifier(lark_cli_binary=lark_bin, recipient_open_id=args.recipient)
        )
        wiki_publisher = (
            None
            if args.no_wiki or not wiki_parent_token
            else FeishuWikiPublisher(lark_cli_binary=lark_bin, parent_node_token=wiki_parent_token)
        )
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    ownership = CockpitOwnershipResolver(
        cockpit_binary=cockpit_bin,
        ttl_seconds=args.owned_apps_ttl,
    )
    diagnoser = (
        None
        if args.skip_diagnosis
        else AgyDiagnosisRunner(
            agy_binary=agy_bin,
            rere_dir=rere_path,
            effort=args.effort,
            timeout_seconds=args.diagnosis_timeout,
            extra_bins=[ve_bin, cockpit_bin, lark_bin, aliyun_bin, glab_bin],
        )
    )
    context_collector = FastContextCollector(
        cockpit_binary=cockpit_bin,
        ve_binary=ve_bin,
        mcp_config_path=mcp_config_path,
    )
    monitor = SreAlertMonitor(
        reader=reader,
        ownership=ownership,
        diagnoser=diagnoser,
        notifier=notifier,
        prober=prober,
        context_collector=context_collector,
        wiki_publisher=wiki_publisher,
        rere_dir=rere_path,
        dry_run=args.dry_run,
        no_send=args.no_send,
        no_wiki=args.no_wiki,
        skip_diagnosis=args.skip_diagnosis,
    )

    if args.init_watermark:
        try:
            state = monitor.initialize_watermark()
        except MonitorError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "ok": True,
                    "action": "initialized",
                    "last_message_position": state["last_message_position"],
                    "last_message_id": state["last_message_id"],
                    "owned_apps_count": state["owned_apps_count"],
                },
                ensure_ascii=False,
            )
        )
        return 0

    if args.replay_message_id or args.replay_latest_owned:
        try:
            outcome = monitor.replay_alert(
                message_id=args.replay_message_id,
                latest_owned=args.replay_latest_owned,
            )
        except MonitorError as exc:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 1
        if args.print_message and outcome.get("feishu_markdown"):
            print(outcome["feishu_markdown"], file=sys.stderr)
        summary = {k: v for k, v in outcome.items() if k != "feishu_markdown"}
        print(json.dumps(summary, ensure_ascii=False))
        return 0 if outcome.get("delivery_status") not in {"failed", "delivery_unknown"} else 1

    if args.once:
        summary = monitor.poll_once()
        if args.print_message:
            for item in summary.get("results", []):
                if item.get("feishu_markdown"):
                    print(item["feishu_markdown"], file=sys.stderr)
        compact = {
            **{k: v for k, v in summary.items() if k != "results"},
            "results": [
                {k: v for k, v in item.items() if k != "feishu_markdown"}
                for item in summary.get("results", [])
            ],
        }
        print(json.dumps(compact, ensure_ascii=False))
        return 0 if summary.get("action") in {"initialized", "polled"} else 1

    # Default to daemon mode (or explicit --daemon)
    return _run_daemon_loop(monitor, poll_interval=args.poll_interval)


if __name__ == "__main__":
    raise SystemExit(main())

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
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import httpx

ROOT = Path(__file__).resolve().parents[1]
TIMEZONE = ZoneInfo("Asia/Shanghai")

DEFAULT_CHAT_ID = "oc_f1b0face2a3826cec0af304c95f9bd8b"
DEFAULT_CHAT_NAME = "【PRO】SRE 告警"
DEFAULT_ALERT_BOT_APP_ID = "cli_a33429f8ed3cd00e"
DEFAULT_ALERT_BOT_NAME = "技术工程平台"
DEFAULT_RECIPIENT_OPEN_ID = "ou_b89c9e16a3f9fb0ebd6509ab701af391"
DEFAULT_RERE_DIR = Path.home() / "Projects" / "rere"
DEFAULT_MCP_CONFIG = Path.home() / ".gemini" / "config" / "mcp_config.json"
DEFAULT_VE_PROFILE = "default"
DEFAULT_ALIYUN_PROFILE = "company-cli-user"
DEFAULT_ALIYUN_REGION = "cn-hangzhou"
DEFAULT_ALIYUN_DMS_TID = "2359"
DEFAULT_GITLAB_HOST = "code.aihuishou.com"
TLS_ERROR_TOPIC_ID = "0995873f-2cd2-4aae-b5f7-353e4b227436"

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
DEFAULT_TOOL_PROBE_TIMEOUT_SECONDS = 8.0
MAX_PROCESSED_HISTORY = 500
MAX_FEISHU_MARKDOWN_CHARS = 12000

OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]{1,128}$")
CHAT_ID_RE = re.compile(r"^oc_[A-Za-z0-9_-]{1,128}$")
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
    "MongoDB",
    "ClickHouse",
    "OceanBase",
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


class DeliveryError(MonitorError):
    """Failed to deliver Feishu direct message."""

    def __init__(self, message: str, *, uncertain: bool = False):
        super().__init__(message)
        self.uncertain = uncertain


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
            raise OwnershipError("未找到 cockpit 可执行文件") from None
        except subprocess.TimeoutExpired:
            raise OwnershipError("cockpit app list 查询超时") from None
        except OSError:
            raise OwnershipError("执行 cockpit app list 失败") from None

        parsed = _parse_json_envelope(proc.stdout)
        if proc.returncode != 0:
            detail = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
            raise OwnershipError(f"cockpit app list 失败（exit={proc.returncode}{f': {detail}' if detail else ''}）")
        if isinstance(parsed, dict) and "message" in parsed:
            raise OwnershipError(f"cockpit app list 返回错误消息：{_sanitize_error_line(str(parsed.get('message')))}")
        if not isinstance(parsed, list):
            raise OwnershipError("cockpit app list 返回非数组 JSON，无法验证应用归属")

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
            if self._snapshot.apps:
                return self._snapshot
            raise
        self.last_error = None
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
        fix = "检查 Crane 登录态或执行 cockpit cluster list 核验登录"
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
            return ToolStatus(name, False, "core", "未找到 cockpit 可执行文件", fix, duration_seconds=round(time.monotonic() - started, 2))
        except subprocess.TimeoutExpired:
            return ToolStatus(name, False, "core", "cockpit 查询超时", fix, duration_seconds=round(time.monotonic() - started, 2))
        except OSError:
            return ToolStatus(name, False, "core", "执行 cockpit 失败", fix, duration_seconds=round(time.monotonic() - started, 2))

        dur = round(time.monotonic() - started, 2)
        parsed = _parse_json_envelope(proc.stdout)
        if proc.returncode != 0:
            detail = _sanitize_error_line(f"{proc.stderr}\n{proc.stdout}")
            return ToolStatus(name, False, "core", f"退出码 {proc.returncode}" + (f"（{detail}）" if detail else ""), fix, duration_seconds=dur)
        if isinstance(parsed, dict) and "message" in parsed:
            return ToolStatus(name, False, "core", _sanitize_error_line(str(parsed.get("message"))), fix, duration_seconds=dur)
        if not isinstance(parsed, list):
            return ToolStatus(name, False, "core", "返回非预期 JSON 结构", fix, duration_seconds=dur)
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
                with httpx.Client(timeout=httpx.Timeout(self.timeout_seconds), follow_redirects=False) as client:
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

    def probe_all(self) -> list[ToolStatus]:
        probes = (
            self.probe_cockpit,
            self.probe_tls,
            self.probe_grafana,
            self.probe_agy,
            self.probe_aliyun_dms,
            self.probe_glab,
            self.probe_rere_dir,
        )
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


def build_diagnosis_prompt(
    alert: AlertCard,
    matched_apps: list[dict[str, Any]],
    local_repos: dict[str, str],
    preflight_statuses: list[ToolStatus] | None = None,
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

    return f"""你是资深线上 SRE 与研发排障专家。你正在为应用负责人「张磊」自动分析一条来自飞书群 `【PRO】SRE 告警` 的真实生产告警。

## 严格安全与输出边界（必须无条件遵守）
1. **严格只读**：严禁执行任何生产变更操作（严禁发布/重启/回滚/扩缩容/切流/执行写库或 DDL/修改 Apollo 配置/修改本地源码或提交 git）。你只负责诊断并给出可执行建议。
2. **禁止浏览器**：严禁使用 Google Chrome 或任何浏览器工具。
3. **禁止发飞书**：严禁调用 `lark-cli` 发送消息；你的全部工作是直接返回最终 Markdown 诊断报告，外层守护进程会统一归档并推送给张磊。
4. **凭据脱敏**：输出中严禁出现任何 Token、AK/SK、密码、连接串、Cookie 或敏感环境变量值。
5. **证据优先、不编造**：所有日志数字、指标值、异常栈、SQL 结果、代码路径与发布版本必须来自本次实查的一手证据；未查证的推断必须显式标注「推测/待核实」。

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

## 可用只读诊断工具（请按告警类型并行交叉核验）
1. **火山引擎 TLS 生产日志**（`ve volclog --profile default tool exec log.search --input '<json>'`）：
   - `pro-jd-sh-service` 四个常用 TopicId：
     - `access`：`ba3aa770-1d4f-449c-85e2-b6524ee1fe2f`
     - `info`：`7c3b7392-0b54-4258-b218-1a8c222f9221`
     - `warn`：`edb54b65-4529-46c4-8b5d-cb03da9c84a5`
     - `error`：`0995873f-2cd2-4aae-b5f7-353e4b227436`
   - 围绕告警时间前后（如前 15 分钟至当前）按目标应用名查 `error`/`warn`/`access` 日志聚合、异常栈、接口路径、状态码、耗时和 `trace`。
2. **Grafana MCP**（Prometheus 指标、Loki/TLS 网关日志等）：
   - 查目标应用或告警指向的 MySQL / Redis / Pod 在告警窗口及最近 5 分钟的真实指标趋势，确认当前是否仍在恶化或已彻底恢复。
3. **Cockpit / Crane CLI**（只读）：
   - 先查 `cockpit cluster list --no-color -o json` 确认生产集群 slug，再查目标应用 workload、Pod 状态/重启次数、近期发布/构建记录（`cockpit service workload list`、`cockpit service pod list`、`cockpit deploy ...` 只读子命令）。
4. **本地源码 & GitLab**：
   - 如定位到具体接口、异常类、SQL 或缓存 Key，直接阅读对应本地源码（或只读 `GITLAB_HOST=code.aihuishou.com glab ...` 核对近期变更）确认调用链路与降级开关。
5. **阿里云 DMS 只读查询**（仅当告警涉及数据库/表/锁/慢查询/空间时按需使用）：
   - `aliyun --profile company-cli-user --region cn-hangzhou dms-enterprise <action> --tid 2359`（严格仅限带明确条件的 `SELECT` / `SHOW` / `EXPLAIN` 并控制 `LIMIT`）。
6. **工具异常显式回报**：若在本次排查过程中遇到**任何工具不可用、认证失效、权限不足、MCP 未就绪或超时**（含 Apollo 缺少凭据等），请继续用其余可用工具完成诊断，并**必须在报告最末尾**追加一行机器可解析注释（供守护进程在飞书消息顶部高亮提醒负责人），格式严格如下（无异常则不要输出该行）：
   `<!-- TOOL_ISSUES_JSON: [{{"tool": "工具名称", "tier": "core", "reason": "简短脱敏原因", "fix": "建议修复动作"}}] -->`

## 输出格式要求（直接输出以下 5 个三级标题，不要寒暄或重复粘贴原始卡片 JSON）
总字数控制在 2200 字以内，信息密度高、结论前置，适合在飞书快速扫读：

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
    ) -> DiagnosisResult:
        prompt = build_diagnosis_prompt(
            alert,
            matched_apps,
            local_repos,
            preflight_statuses=preflight_statuses,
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


def render_feishu_markdown(
    alert: AlertCard,
    matched_apps: list[dict[str, Any]],
    diagnosis: DiagnosisResult,
    *,
    tool_issues: list[ToolStatus] | None = None,
    archive_path: Path | None = None,
) -> str:
    issues = [item for item in (tool_issues or []) if not item.ok]
    sev_upper = alert.severity.upper()
    icon = "🚨" if sev_upper in {"FATAL", "CRITICAL", "P0", "P1"} else "⚠️"
    state_label = "卡片显示已恢复（补做根因复盘）" if alert.is_recovered else "触发中"
    dup_label = " · 重复告警" if alert.is_duplicate_tag else ""
    tool_warn_badge = f" · ⚠️ {len(issues)} 项工具不可用" if issues else ""
    matched_desc = "、".join(
        f"`{_escape_inline(m['name'])}`" + (f"（{m['team']}）" if m.get("team") else "")
        for m in matched_apps
    )
    if alert.app_source == "service_fallback":
        matched_desc += "（由服务字段兜底匹配）"

    links: list[str] = []
    if alert.detail_url:
        links.append(f"[Crane 告警详情]({alert.detail_url})")
    if alert.message_app_link:
        links.append(f"[原告警消息]({alert.message_app_link})")
    link_suffix = f" | {' · '.join(links)}" if links else ""

    lines = [
        f"{icon} **【SRE 告警自动分析】{_escape_inline(alert.title)}**",
        f"- **命中负责应用**：{matched_desc}",
        f"- **等级 / 状态**：**{_escape_inline(alert.severity)}**{dup_label} | {state_label}{tool_warn_badge}",
        f"- **触发时间**：{_escape_inline(alert.alert_time)}",
        f"- **告警编号**：`{_escape_inline(alert.alert_code)}`{link_suffix}",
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
    if alert.summary:
        lines.append(f"- **告警摘要**：{_escape_inline(alert.summary)}")

    if issues:
        lines.append("")
        lines.extend(_render_tool_issues_lines(issues))

    lines.append("")
    lines.append("---")
    lines.append("")

    if diagnosis.ok and diagnosis.markdown.strip():
        lines.append(diagnosis.markdown.strip())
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

    footer_bits: list[str] = []
    if diagnosis.duration_seconds is not None:
        footer_bits.append(f"诊断耗时 {diagnosis.duration_seconds:.1f}s")
    if diagnosis.conversation_id:
        footer_bits.append(f"诊断会话 `{diagnosis.conversation_id}`")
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
        suffix = "\n\n（消息超出飞书长度上限已截断，完整报告请查看本地归档文件）"
        rendered = rendered[: MAX_FEISHU_MARKDOWN_CHARS - len(suffix)] + suffix
    return rendered


def render_archive_markdown(
    alert: AlertCard,
    matched_apps: list[dict[str, Any]],
    local_repos: dict[str, str],
    diagnosis: DiagnosisResult,
    *,
    tool_issues: list[ToolStatus] | None = None,
) -> str:
    issues = [item for item in (tool_issues or []) if not item.ok]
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
    )
    json_payload = {
        "schema": "sre_alert_analysis_v1",
        "generated_at": _now_iso(),
        "alert": alert.to_dict(),
        "matched_apps": matched_apps,
        "local_repos": local_repos,
        "tool_issues": [item.to_dict() for item in issues],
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
        state_file: Path = STATE_FILE,
        archive_dir: Path = ARCHIVE_DIR,
        rere_dir: Path = DEFAULT_RERE_DIR,
        alert_bot_app_id: str = DEFAULT_ALERT_BOT_APP_ID,
        alert_bot_name: str = DEFAULT_ALERT_BOT_NAME,
        page_size: int = DEFAULT_PAGE_SIZE,
        max_catchup_pages: int = DEFAULT_MAX_CATCHUP_PAGES,
        dry_run: bool = False,
        no_send: bool = False,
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
        self.state_file = state_file
        self.archive_dir = archive_dir
        self.rere_dir = rere_dir
        self.alert_bot_app_id = alert_bot_app_id
        self.alert_bot_name = alert_bot_name
        self.page_size = page_size
        self.max_catchup_pages = max_catchup_pages
        self.dry_run = dry_run
        self.no_send = no_send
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
        if self.prober is not None:
            preflight_statuses = self.prober.probe_all()
            preflight_bad = [s for s in preflight_statuses if not s.ok]
            if preflight_bad:
                _log(
                    "tool_preflight_issues",
                    message_id=alert.message_id,
                    alert_code=alert.alert_code,
                    issues=[{"tool": s.tool, "tier": s.tier, "reason": s.reason} for s in preflight_bad],
                )

        if self.skip_diagnosis or self.diagnoser is None:
            diagnosis = DiagnosisResult(
                ok=False,
                markdown="",
                duration_seconds=0.0,
                error="已跳过自动深度诊断（--skip-diagnosis）",
                engine="skipped",
            )
        elif preflight_statuses:
            diagnosis = self.diagnoser.analyze(
                alert,
                matched_apps,
                local_repos,
                preflight_statuses=preflight_statuses,
            )
        else:
            diagnosis = self.diagnoser.analyze(alert, matched_apps, local_repos)

        extra_issues: list[ToolStatus] = []
        ownership_err = getattr(self.ownership, "last_error", None)
        if ownership_err:
            extra_issues.append(
                ToolStatus(
                    tool="Cockpit (Crane 应用清单刷新)",
                    ok=False,
                    tier="core",
                    reason=f"刷新失败，当前回退使用旧缓存（{ownership_err}）",
                    fix="检查 Crane 登录态或执行 `cockpit app list` 核验",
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

        suffix = f"{archive_suffix}-preview" if self.dry_run else archive_suffix
        md_path, json_path = write_archive(
            alert,
            matched_apps,
            local_repos,
            diagnosis,
            tool_issues=tool_issues,
            archive_dir=self.archive_dir,
            suffix=suffix,
        )
        feishu_markdown = render_feishu_markdown(
            alert,
            matched_apps,
            diagnosis,
            tool_issues=tool_issues,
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
    ) -> None:
        if self.no_send or self.dry_run or self.notifier is None:
            return
        now_ts = time.time()
        last_notified = float(state.get("last_ownership_notified_at") or 0.0)
        if now_ts - last_notified < self.ownership_alert_cooldown_seconds:
            return
        apps_text = "、".join(f"`{_escape_inline(a)}`" for a in alert.candidate_apps) or "-"
        link_bit = f" | [Crane 告警详情]({alert.detail_url})" if alert.detail_url else ""
        markdown = "\n".join(
            [
                "⚠️ **【SRE 告警工具不可用提醒】Cockpit 无法校验应用归属**",
                f"- **受阻告警**：{_escape_inline(alert.title)}（等级 `{_escape_inline(alert.severity)}`）",
                f"- **相关应用**：{apps_text}",
                f"- **告警编号**：`{_escape_inline(alert.alert_code)}`{link_bit}",
                f"- **工具异常**：`Cockpit (Crane)` — {_escape_inline(error_text)}",
                "- **当前处理**：已暂停推进水位线，修复 `cockpit` 登录态后将自动重试该告警分析。",
                "- **建议修复**：运行 `cockpit app list --no-color -o json` 核验并重新登录 Crane。",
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

    def _maybe_notify_stale_cockpit(self, state: dict[str, Any], error_text: str) -> None:
        if self.no_send or self.dry_run or self.notifier is None:
            return
        now_ts = time.time()
        last_notified = float(state.get("last_stale_cockpit_notified_at") or 0.0)
        if now_ts - last_notified < self.failure_alert_cooldown_seconds:
            return
        markdown = "\n".join(
            [
                "⚠️ **【SRE 告警工具异常提醒】Cockpit 应用清单刷新失败**",
                f"- **工具异常**：`Cockpit (Crane)` — {_escape_inline(error_text)}",
                f"- **当前影响**：暂时沿用本地缓存（{self.ownership.cached_count} 个应用）做归属判断，新增或转交的应用可能无法及时识别，且深度诊断时无法查实时 Pod/发布状态。",
                "- **建议修复**：运行 `cockpit app list` 核验并刷新 Crane 登录态。",
            ]
        )
        bucket = int(now_ts // max(1, self.failure_alert_cooldown_seconds))
        idem = f"sre-cockpit-stale-{bucket}"
        try:
            self.notifier.send_markdown(markdown, idempotency_key=idem, dry_run=False)
            state["last_stale_cockpit_notified_at"] = now_ts
            _log("stale_cockpit_alert_sent")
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
                self._maybe_notify_ownership_failure(state, alert, str(exc))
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
                    self._maybe_notify_stale_cockpit(state, stale_err)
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

    prober = ToolHealthProber(
        cockpit_binary=cockpit_bin,
        ve_binary=ve_bin,
        aliyun_binary=aliyun_bin,
        glab_binary=glab_bin,
        agy_binary=agy_bin,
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
    monitor = SreAlertMonitor(
        reader=reader,
        ownership=ownership,
        diagnoser=diagnoser,
        notifier=notifier,
        prober=prober,
        rere_dir=rere_path,
        dry_run=args.dry_run,
        no_send=args.no_send,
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

"""Daily ARTEX penetration scan across TLS access & Istio gateway logs with Feishu reporting."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import httpx

ROOT = Path(__file__).resolve().parents[1]
TIMEZONE = ZoneInfo("Asia/Shanghai")

TLS_ACCESS_TOPIC_ID = "ba3aa770-1d4f-449c-85e2-b6524ee1fe2f"
ISTIO_GATEWAY_SOURCES = (
    ("istio_gateway_sh", "上海 Istio 网关", "dfxosjify1og0e"),
    ("istio_gateway_bj", "北京 Istio 网关", "afz77qtgxm48wb"),
)

DEFAULT_RECIPIENT_OPEN_ID = "ou_b89c9e16a3f9fb0ebd6509ab701af391"
DEFAULT_VE_PROFILE = "default"
DEFAULT_MCP_CONFIG = Path.home() / ".gemini" / "config" / "mcp_config.json"

RUNTIME_DIR = ROOT / ".data" / "artex-monitor"
DELIVERY_DIR = RUNTIME_DIR / "deliveries"
ARCHIVE_DIR = ROOT / "tmp" / "artex-monitor"

OPEN_ID_RE = re.compile(r"^ou_[A-Za-z0-9_-]{1,128}$")
MAX_FEISHU_MARKDOWN_CHARS = 12000

TLS_ACCESS_PRIMARY_QUERY = (
    "userAgent: artex | "
    "select topic, host, userAgent, xForwardedFor, httpMethod, httpCode, "
    "count(*) as cnt, min(requestTime) as first_t, max(requestTime) as last_t, "
    "arbitrary(path) as sample_path, arbitrary(responseCode) as sample_response_code, "
    "arbitrary(requestId) as sample_request_id, arbitrary(trace) as sample_trace, "
    "arbitrary(requestTime) as sample_time "
    "group by topic, host, userAgent, xForwardedFor, httpMethod, httpCode "
    "order by cnt desc limit 50"
)
TLS_ACCESS_TOP_PATHS_QUERY = (
    "userAgent: artex | "
    "select topic, host, httpMethod, path, "
    "count(*) as cnt, min(requestTime) as first_t, max(requestTime) as last_t "
    "group by topic, host, httpMethod, path "
    "order by cnt desc limit 30"
)

GATEWAY_PRIMARY_QUERY = (
    "user_agent: artex | "
    "SELECT app, authority, route_name, upstream_cluster, user_agent, x_forwarded_for, "
    "response_code, status_code, count(*) AS cnt, "
    "count_if(waf_trace_id IS NULL OR waf_trace_id = '' OR waf_trace_id = 'null' "
    "OR waf_trace_id = '-') AS no_waf_cnt, "
    "min(__time__) AS first_ms, max(__time__) AS last_ms, "
    "arbitrary(method) AS sample_method, arbitrary(path) AS sample_path, "
    "arbitrary(request_id) AS sample_request_id, arbitrary(start_time) AS sample_time "
    "GROUP BY app, authority, route_name, upstream_cluster, user_agent, x_forwarded_for, "
    "response_code, status_code "
    "ORDER BY cnt DESC LIMIT 50"
)
GATEWAY_FALLBACK_QUERY = (
    "artex | "
    "SELECT app, authority, route_name, upstream_cluster, user_agent, x_forwarded_for, "
    "path, response_code, status_code, count(*) AS cnt, "
    "count_if(waf_trace_id IS NULL OR waf_trace_id = '' OR waf_trace_id = 'null' "
    "OR waf_trace_id = '-') AS no_waf_cnt, "
    "min(__time__) AS first_ms, max(__time__) AS last_ms, "
    "arbitrary(method) AS sample_method, arbitrary(request_id) AS sample_request_id, "
    "arbitrary(start_time) AS sample_time "
    "GROUP BY app, authority, route_name, upstream_cluster, user_agent, x_forwarded_for, "
    "path, response_code, status_code "
    "ORDER BY cnt DESC LIMIT 30"
)
GATEWAY_TOP_PATHS_QUERY = (
    "user_agent: artex | "
    "SELECT app, authority, route_name, upstream_cluster, method, "
    "split_part(path, '?', 1) AS base_path, count(*) AS cnt, "
    "arbitrary(path) AS sample_full_path, min(__time__) AS first_ms, max(__time__) AS last_ms "
    "GROUP BY app, authority, route_name, upstream_cluster, method, base_path "
    "ORDER BY cnt DESC LIMIT 30"
)


class ScanError(RuntimeError):
    """A safe error message that never includes credentials or raw tokens."""


class DeliveryError(RuntimeError):
    """A Feishu delivery error with explicit uncertainty tracking."""

    def __init__(self, message: str, *, uncertain: bool = False):
        super().__init__(message)
        self.uncertain = uncertain


@dataclass(frozen=True)
class ScanWindow:
    report_date: str
    start: datetime
    end: datetime
    truncated_to_now: bool = False
    custom_range: bool = False

    @property
    def is_formal_daily(self) -> bool:
        return not self.truncated_to_now and not self.custom_range

    @property
    def start_ms(self) -> int:
        return int(self.start.timestamp() * 1000)

    @property
    def end_ms(self) -> int:
        return int(self.end.timestamp() * 1000)

    @property
    def label(self) -> str:
        base = f"{self.start.strftime('%Y-%m-%d %H:%M:%S')} ~ {self.end.strftime('%Y-%m-%d %H:%M:%S')} (Asia/Shanghai)"
        return f"{base}（截至执行时刻）" if self.truncated_to_now else base


def resolve_window(
    *,
    now: datetime | None = None,
    date_str: str | None = None,
    start_iso: str | None = None,
    end_iso: str | None = None,
) -> ScanWindow:
    current = (now or datetime.now(TIMEZONE)).astimezone(TIMEZONE)
    if start_iso or end_iso:
        if not (start_iso and end_iso):
            raise ValueError("--start 与 --end 必须同时指定")
        start = _parse_dt(start_iso)
        end = _parse_dt(end_iso)
        if end <= start:
            raise ValueError("--end 必须晚于 --start")
        return ScanWindow(
            report_date=end.strftime("%Y-%m-%d"),
            start=start,
            end=end,
            truncated_to_now=False,
            custom_range=True,
        )

    if date_str:
        try:
            target_day = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=TIMEZONE)
        except ValueError as exc:
            raise ValueError("日期格式必须为 YYYY-MM-DD") from exc
    else:
        target_day = current.replace(hour=0, minute=0, second=0, microsecond=0)

    scheduled_end = target_day.replace(hour=12, minute=0, second=0, microsecond=0)
    scheduled_start = scheduled_end - timedelta(days=1)
    truncated = False
    end = scheduled_end
    if scheduled_end > current:
        end = current
        truncated = True
    if end <= scheduled_start:
        raise ValueError("当前时间早于扫描窗口起点，请指定更早的 --date 或使用 --start/--end")
    return ScanWindow(
        report_date=target_day.strftime("%Y-%m-%d"),
        start=scheduled_start,
        end=end,
        truncated_to_now=truncated,
    )


def _parse_dt(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=TIMEZONE)
    return parsed.astimezone(TIMEZONE)


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return default


def _clean_text(value: Any, fallback: str = "-") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    if not text or text.lower() == "null":
        return fallback
    return text


def _ms_to_cst(value: Any) -> str:
    ms = _int(value, -1)
    if ms <= 0:
        return "-"
    return datetime.fromtimestamp(ms / 1000, tz=TIMEZONE).strftime("%Y-%m-%d %H:%M:%S")


def _iso_to_cst(value: Any) -> str:
    text = _clean_text(value, "")
    if not text:
        return "-"
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=TIMEZONE)
        return dt.astimezone(TIMEZONE).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return text[:19]


def parse_upstream_service(upstream_cluster: str) -> str:
    text = _clean_text(upstream_cluster, "-")
    if text == "-":
        return "-"
    parts = text.split("|")
    fqdn = parts[-1] if len(parts) >= 4 else text
    if ".svc.cluster.local" in fqdn:
        short = fqdn.split(".svc.cluster.local", 1)[0]
        segs = short.split(".")
        if len(segs) >= 2:
            return f"{segs[0]} ({segs[1]})"
        return short
    return fqdn


def _is_internal_host(host: str, xff: str) -> bool:
    host_clean = _clean_text(host, "")
    xff_clean = _clean_text(xff, "-")
    return ".svc.cluster.local" in host_clean or xff_clean == "-"


def _extract_trace_id(trace: Any) -> str:
    text = _clean_text(trace, "-")
    if text == "-":
        return "-"
    match = re.search(r"\[([0-9a-fA-F]{16,64}),", text)
    if match:
        return match.group(1)
    return text[:48]


def _truncate_path(path: str, limit: int = 120) -> str:
    text = _clean_text(path, "-")
    text = text.replace("\n", " ").replace("\r", " ")
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def _escape_md_inline(text: str) -> str:
    return text.replace("`", "'").replace("\n", " ").replace("\r", " ")


def _subprocess_env(extra_bins: list[str] | None = None, extra_env: dict[str, str] | None = None) -> dict[str, str]:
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


def load_grafana_config(
    *,
    grafana_url: str | None = None,
    grafana_token: str | None = None,
    mcp_config_path: Path = DEFAULT_MCP_CONFIG,
) -> tuple[str, str]:
    url = (grafana_url or os.environ.get("GRAFANA_URL") or "").strip()
    token = (grafana_token or os.environ.get("GRAFANA_SERVICE_ACCOUNT_TOKEN") or "").strip()
    if url and token:
        return url.rstrip("/"), token
    try:
        has_config = mcp_config_path.is_file()
    except OSError as exc:
        raise ScanError("无法访问本地 Grafana MCP 配置") from exc
    if has_config:
        try:
            config = json.loads(mcp_config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ScanError("无法读取本地 Grafana MCP 配置") from exc
        grafana_env = config.get("mcpServers", {}).get("grafana", {}).get("env", {})
        if isinstance(grafana_env, dict):
            url = url or str(grafana_env.get("GRAFANA_URL") or "").strip()
            token = token or str(grafana_env.get("GRAFANA_SERVICE_ACCOUNT_TOKEN") or "").strip()
    if not url or not token:
        raise ScanError("缺少 Grafana 地址或 Service Account Token 配置")
    return url.rstrip("/"), token


class TlsAccessClient:
    """Read-only TLS access log client backed by local `ve volclog`."""

    def __init__(
        self,
        *,
        ve_binary: str = "ve",
        profile: str = DEFAULT_VE_PROFILE,
        topic_id: str = TLS_ACCESS_TOPIC_ID,
        timeout_seconds: float = 60.0,
    ):
        self.ve_binary = ve_binary
        self.profile = profile
        self.topic_id = topic_id
        self.timeout_seconds = timeout_seconds

    def query(self, sql: str, window: ScanWindow) -> tuple[list[dict[str, Any]], bool]:
        payload = json.dumps(
            {
                "TopicId": self.topic_id,
                "Query": sql,
                "StartTime": window.start_ms,
                "EndTime": window.end_ms,
            },
            ensure_ascii=False,
        )
        cmd = [
            self.ve_binary,
            "volclog",
            "--profile",
            self.profile,
            "tool",
            "exec",
            "log.search",
            "--input",
            payload,
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                env=_subprocess_env([self.ve_binary]),
            )
        except FileNotFoundError:
            raise ScanError("未找到 ve 可执行文件") from None
        except subprocess.TimeoutExpired:
            raise ScanError("TLS access 查询超时") from None
        except OSError:
            raise ScanError("执行 ve volclog 失败") from None

        try:
            body = json.loads(proc.stdout)
        except (ValueError, TypeError):
            body = None

        if proc.returncode != 0 or not isinstance(body, dict) or body.get("status") != "success":
            err = body.get("error") if isinstance(body, dict) else None
            code = err.get("code") if isinstance(err, dict) else None
            kind = err.get("kind") if isinstance(err, dict) else None
            detail = f" ({code or kind})" if (code or kind) else ""
            raise ScanError(f"TLS access 查询失败{detail}；请检查网络与 ve 凭证")

        data = body.get("data")
        if not isinstance(data, dict):
            raise ScanError("TLS access 返回结构异常")
        complete = data.get("ResultStatus") == "complete"
        analysis = data.get("AnalysisResult")
        rows = analysis.get("Data") if isinstance(analysis, dict) else None
        if not isinstance(rows, list):
            raise ScanError("TLS access 分析结果缺失")
        return [row for row in rows if isinstance(row, dict)], complete


class GrafanaGatewayClient:
    """Read-only Istio gateway TLS datasource client via Grafana /api/ds/query."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        timeout_seconds: float = 30.0,
        http_client: httpx.Client | None = None,
    ):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self._owns_client = http_client is None
        self.http = http_client or httpx.Client(
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,
        )

    def close(self) -> None:
        if self._owns_client:
            self.http.close()

    def query(self, datasource_uid: str, tls_query: str, window: ScanWindow) -> list[dict[str, Any]]:
        body = {
            "queries": [
                {
                    "refId": "A",
                    "datasource": {
                        "uid": datasource_uid,
                        "type": "tls-grafana-datasource",
                    },
                    "tls_query": tls_query,
                    "xcol": "table",
                    "ycol": "",
                }
            ],
            "from": str(window.start_ms),
            "to": str(window.end_ms),
        }
        try:
            resp = self.http.post(
                f"{self.base_url}/api/ds/query",
                headers={"Authorization": f"Bearer {self.token}"},
                json=body,
            )
        except httpx.TimeoutException:
            raise ScanError(f"Grafana 查询超时 ({datasource_uid})") from None
        except httpx.HTTPError:
            raise ScanError(f"Grafana 网络请求失败 ({datasource_uid})") from None

        if resp.status_code != 200:
            raise ScanError(f"Grafana 返回 HTTP {resp.status_code} ({datasource_uid})")

        try:
            payload = resp.json()
        except ValueError:
            raise ScanError(f"Grafana 返回非 JSON 响应 ({datasource_uid})") from None

        result_a = payload.get("results", {}).get("A") if isinstance(payload, dict) else None
        if not isinstance(result_a, dict):
            raise ScanError(f"Grafana 响应缺少结果集 ({datasource_uid})")
        if result_a.get("error") or result_a.get("status", 200) != 200:
            raise ScanError(f"Grafana 数据源查询错误 ({datasource_uid})")

        frames = result_a.get("frames") or []
        if not frames:
            return []
        frame = frames[0]
        fields = [f.get("name") for f in frame.get("schema", {}).get("fields", [])]
        values = frame.get("data", {}).get("values", [])
        if not fields or not values:
            return []
        row_count = len(values[0]) if values else 0
        rows: list[dict[str, Any]] = []
        for idx in range(row_count):
            row: dict[str, Any] = {}
            for col_idx, col_name in enumerate(fields):
                if not col_name or col_idx >= len(values):
                    continue
                col_vals = values[col_idx]
                row[col_name] = col_vals[idx] if idx < len(col_vals) else None
            rows.append(row)
        return rows


def filter_suspicious_fallback_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep non-UA fallback matches only when `artex` appears in the request path."""
    suspicious: list[dict[str, Any]] = []
    for row in rows:
        ua = _clean_text(row.get("user_agent"), "").lower()
        path = _clean_text(row.get("path"), "").lower()
        if "artex" in ua:
            continue
        if "artex" in path:
            suspicious.append(row)
    return suspicious


def collect_scan_data(
    window: ScanWindow,
    *,
    tls_client: TlsAccessClient,
    grafana_client: GrafanaGatewayClient | None,
    grafana_init_error: str | None = None,
) -> dict[str, Any]:
    sources: dict[str, dict[str, Any]] = {}

    # 1. TLS access topic via ve volclog
    try:
        primary_rows, primary_complete = tls_client.query(TLS_ACCESS_PRIMARY_QUERY, window)
        total_hits = sum(_int(r.get("cnt")) for r in primary_rows)
        top_paths: list[dict[str, Any]] = []
        paths_complete = True
        if total_hits > 0:
            top_paths, paths_complete = tls_client.query(TLS_ACCESS_TOP_PATHS_QUERY, window)
        sources["tls_access"] = {
            "label": "生产 TLS 应用访问日志 (access)",
            "ok": True,
            "complete": primary_complete and paths_complete,
            "error": None,
            "hit_count": total_hits,
            "rows": primary_rows,
            "top_paths": top_paths,
        }
    except ScanError as exc:
        sources["tls_access"] = {
            "label": "生产 TLS 应用访问日志 (access)",
            "ok": False,
            "complete": False,
            "error": str(exc),
            "hit_count": 0,
            "rows": [],
            "top_paths": [],
        }

    # 2 & 3. Shanghai and Beijing Istio gateways via Grafana TLS datasource
    for source_key, source_label, uid in ISTIO_GATEWAY_SOURCES:
        if grafana_client is None:
            sources[source_key] = {
                "label": source_label,
                "uid": uid,
                "ok": False,
                "complete": False,
                "error": grafana_init_error or "Grafana 客户端未初始化",
                "hit_count": 0,
                "rows": [],
                "fallback_rows": [],
                "top_paths": [],
            }
            continue
        try:
            primary_rows = grafana_client.query(uid, GATEWAY_PRIMARY_QUERY, window)
            fallback_raw = grafana_client.query(uid, GATEWAY_FALLBACK_QUERY, window)
            fallback_rows = filter_suspicious_fallback_rows(fallback_raw)
            primary_hits = sum(_int(r.get("cnt")) for r in primary_rows)
            fallback_hits = sum(_int(r.get("cnt")) for r in fallback_rows)
            top_paths = []
            if primary_hits > 0:
                top_paths = grafana_client.query(uid, GATEWAY_TOP_PATHS_QUERY, window)
            sources[source_key] = {
                "label": source_label,
                "uid": uid,
                "ok": True,
                "complete": True,
                "error": None,
                "hit_count": primary_hits + fallback_hits,
                "primary_hit_count": primary_hits,
                "fallback_hit_count": fallback_hits,
                "rows": primary_rows,
                "fallback_rows": fallback_rows,
                "top_paths": top_paths,
            }
        except ScanError as exc:
            sources[source_key] = {
                "label": source_label,
                "uid": uid,
                "ok": False,
                "complete": False,
                "error": str(exc),
                "hit_count": 0,
                "rows": [],
                "fallback_rows": [],
                "top_paths": [],
            }

    return analyze_scan(window, sources)


def analyze_scan(window: ScanWindow, sources: dict[str, dict[str, Any]]) -> dict[str, Any]:
    gateway_route_map: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    gateway_total = 0

    for source_key, source_label, _uid in ISTIO_GATEWAY_SOURCES:
        src = sources.get(source_key, {})
        if not src.get("ok"):
            continue
        all_rows = [
            *[(row, "user_agent") for row in src.get("rows", [])],
            *[(row, "path_fallback") for row in src.get("fallback_rows", [])],
        ]
        for row, match_type in all_rows:
            cnt = _int(row.get("cnt"))
            if cnt <= 0:
                continue
            gateway_total += cnt
            app = _clean_text(row.get("app"))
            authority = _clean_text(row.get("authority"))
            route_name = _clean_text(row.get("route_name"))
            upstream_service = parse_upstream_service(str(row.get("upstream_cluster") or ""))
            key = (source_label, app, authority, route_name, upstream_service)
            bucket = gateway_route_map.setdefault(
                key,
                {
                    "cluster": source_label,
                    "gateway_app": app,
                    "authority": authority,
                    "route_name": route_name,
                    "upstream_service": upstream_service,
                    "hit_count": 0,
                    "no_waf_count": 0,
                    "first_ms": None,
                    "last_ms": None,
                    "source_ips": Counter(),
                    "user_agents": Counter(),
                    "response_codes": Counter(),
                    "status_codes": Counter(),
                    "match_types": set(),
                    "top_paths": [],
                    "samples": [],
                },
            )
            bucket["hit_count"] += cnt
            bucket["no_waf_count"] += _int(row.get("no_waf_cnt"))
            bucket["match_types"].add(match_type)
            first_ms = _int(row.get("first_ms"), -1)
            last_ms = _int(row.get("last_ms"), -1)
            if first_ms > 0 and (bucket["first_ms"] is None or first_ms < bucket["first_ms"]):
                bucket["first_ms"] = first_ms
            if last_ms > 0 and (bucket["last_ms"] is None or last_ms > bucket["last_ms"]):
                bucket["last_ms"] = last_ms

            ip = _clean_text(row.get("x_forwarded_for"))
            ua = _clean_text(row.get("user_agent"))
            rc = _clean_text(row.get("response_code"))
            sc = _clean_text(row.get("status_code"))
            bucket["source_ips"][ip] += cnt
            bucket["user_agents"][ua] += cnt
            bucket["response_codes"][rc] += cnt
            if sc != "-":
                bucket["status_codes"][sc] += cnt

            sample_path = _clean_text(row.get("sample_path") or row.get("path"), "")
            sample_req_id = _clean_text(row.get("sample_request_id"), "-")
            sample_method = _clean_text(row.get("sample_method"), "-")
            sample_time = _iso_to_cst(row.get("sample_time")) if row.get("sample_time") else _ms_to_cst(first_ms)
            if sample_path:
                sample_key = (sample_method, sample_path, rc, ip, ua)
                existing_keys = {
                    (s["method"], s["path"], s["response_code"], s["source_ip"], s["user_agent"])
                    for s in bucket["samples"]
                }
                if sample_key not in existing_keys and len(bucket["samples"]) < 4:
                    bucket["samples"].append(
                        {
                            "time": sample_time,
                            "method": sample_method,
                            "path": sample_path,
                            "response_code": rc,
                            "status_code": sc,
                            "source_ip": ip,
                            "user_agent": ua,
                            "request_id": sample_req_id,
                            "waf_bypassed": _int(row.get("no_waf_cnt")) > 0,
                            "hits_in_group": cnt,
                        }
                    )

        # Attach top paths to corresponding gateway route
        for path_row in src.get("top_paths", []):
            cnt = _int(path_row.get("cnt"))
            if cnt <= 0:
                continue
            key = (
                source_label,
                _clean_text(path_row.get("app")),
                _clean_text(path_row.get("authority")),
                _clean_text(path_row.get("route_name")),
                parse_upstream_service(str(path_row.get("upstream_cluster") or "")),
            )
            bucket = gateway_route_map.get(key)
            if bucket is not None:
                base_path = _clean_text(path_row.get("base_path") or path_row.get("path"))
                sample_full = _clean_text(path_row.get("sample_full_path"), base_path)
                bucket["top_paths"].append(
                    {
                        "method": _clean_text(path_row.get("method")),
                        "path": base_path,
                        "sample_full_path": sample_full,
                        "hit_count": cnt,
                    }
                )

    gateway_routes: list[dict[str, Any]] = []
    for bucket in sorted(gateway_route_map.values(), key=lambda x: x["hit_count"], reverse=True):
        no_waf = bucket["no_waf_count"]
        total = bucket["hit_count"]
        if no_waf == total:
            waf_status = "未经过 WAF（直连源站）"
        elif no_waf == 0:
            waf_status = "经过 WAF"
        else:
            waf_status = f"部分未经过 WAF（{no_waf}/{total}）"
        gateway_routes.append(
            {
                "cluster": bucket["cluster"],
                "gateway_app": bucket["gateway_app"],
                "authority": bucket["authority"],
                "route_name": bucket["route_name"],
                "upstream_service": bucket["upstream_service"],
                "route_display": (
                    f"{bucket['authority']} → {bucket['cluster']}({bucket['gateway_app']}) "
                    f"/ 路由 {bucket['route_name']} → {bucket['upstream_service']}"
                ),
                "hit_count": total,
                "no_waf_count": no_waf,
                "waf_status": waf_status,
                "first_at": _ms_to_cst(bucket["first_ms"]),
                "last_at": _ms_to_cst(bucket["last_ms"]),
                "source_ips": [ip for ip, _ in bucket["source_ips"].most_common()],
                "user_agents": [ua for ua, _ in bucket["user_agents"].most_common()],
                "response_codes": dict(bucket["response_codes"].most_common()),
                "status_codes": dict(bucket["status_codes"].most_common()),
                "match_types": sorted(bucket["match_types"]),
                "top_paths": sorted(bucket["top_paths"], key=lambda x: x["hit_count"], reverse=True)[:10],
                "samples": bucket["samples"],
            }
        )

    # TLS access app-layer routes (entry vs internal downstream propagation)
    access_src = sources.get("tls_access", {})
    app_entry_map: dict[tuple[str, str], dict[str, Any]] = {}
    downstream_map: dict[tuple[str, str], dict[str, Any]] = {}
    access_total = 0

    if access_src.get("ok"):
        for row in access_src.get("rows", []):
            cnt = _int(row.get("cnt"))
            if cnt <= 0:
                continue
            access_total += cnt
            topic = _clean_text(row.get("topic"))
            host = _clean_text(row.get("host"))
            xff = _clean_text(row.get("xForwardedFor"))
            ua = _clean_text(row.get("userAgent"))
            method = _clean_text(row.get("httpMethod"))
            code = _clean_text(row.get("httpCode"))
            first_t = _clean_text(row.get("first_t"))
            last_t = _clean_text(row.get("last_t"))
            target_map = downstream_map if _is_internal_host(host, xff) else app_entry_map
            bucket = target_map.setdefault(
                (host, topic),
                {
                    "host": host,
                    "service": topic,
                    "hit_count": 0,
                    "first_at": None,
                    "last_at": None,
                    "source_ips": Counter(),
                    "user_agents": Counter(),
                    "http_codes": Counter(),
                    "methods": Counter(),
                    "top_paths": [],
                    "samples": [],
                },
            )
            bucket["hit_count"] += cnt
            if first_t != "-" and (bucket["first_at"] is None or first_t < bucket["first_at"]):
                bucket["first_at"] = first_t
            if last_t != "-" and (bucket["last_at"] is None or last_t > bucket["last_at"]):
                bucket["last_at"] = last_t
            if xff != "-":
                bucket["source_ips"][xff] += cnt
            bucket["user_agents"][ua] += cnt
            bucket["http_codes"][code] += cnt
            bucket["methods"][method] += cnt

            sample_path = _clean_text(row.get("sample_path"), "")
            if sample_path and len(bucket["samples"]) < 3:
                bucket["samples"].append(
                    {
                        "time": _clean_text(row.get("sample_time"), first_t),
                        "method": method,
                        "path": sample_path,
                        "http_code": code,
                        "response_code": _clean_text(row.get("sample_response_code")),
                        "source_ip": xff,
                        "user_agent": ua,
                        "trace_id": _extract_trace_id(row.get("sample_trace")),
                        "request_id": _clean_text(row.get("sample_request_id")),
                        "hits_in_group": cnt,
                    }
                )

        for path_row in access_src.get("top_paths", []):
            cnt = _int(path_row.get("cnt"))
            if cnt <= 0:
                continue
            host = _clean_text(path_row.get("host"))
            topic = _clean_text(path_row.get("topic"))
            bucket = app_entry_map.get((host, topic)) or downstream_map.get((host, topic))
            if bucket is not None:
                bucket["top_paths"].append(
                    {
                        "method": _clean_text(path_row.get("httpMethod")),
                        "path": _clean_text(path_row.get("path")),
                        "hit_count": cnt,
                    }
                )

    def _finalize_app_buckets(mapping: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, Any]]:
        items = []
        for bucket in sorted(mapping.values(), key=lambda x: x["hit_count"], reverse=True):
            items.append(
                {
                    "host": bucket["host"],
                    "service": bucket["service"],
                    "hit_count": bucket["hit_count"],
                    "first_at": bucket["first_at"] or "-",
                    "last_at": bucket["last_at"] or "-",
                    "source_ips": [ip for ip, _ in bucket["source_ips"].most_common()],
                    "user_agents": [ua for ua, _ in bucket["user_agents"].most_common()],
                    "http_codes": dict(bucket["http_codes"].most_common()),
                    "methods": dict(bucket["methods"].most_common()),
                    "top_paths": sorted(bucket["top_paths"], key=lambda x: x["hit_count"], reverse=True)[:10],
                    "samples": bucket["samples"],
                }
            )
        return items

    app_entry_routes = _finalize_app_buckets(app_entry_map)
    downstream_services = _finalize_app_buckets(downstream_map)

    all_ips = Counter()
    all_uas = Counter()
    for route in gateway_routes:
        for ip in route["source_ips"]:
            all_ips[ip] += route["hit_count"]
        for ua in route["user_agents"]:
            all_uas[ua] += route["hit_count"]
    for route in app_entry_routes:
        for ip in route["source_ips"]:
            all_ips[ip] += route["hit_count"]
        for ua in route["user_agents"]:
            all_uas[ua] += route["hit_count"]

    failed_sources = [
        {"key": key, "label": src["label"], "error": src["error"]}
        for key, src in sources.items()
        if not src.get("ok")
    ]
    incomplete_sources = [
        {"key": key, "label": src["label"]}
        for key, src in sources.items()
        if src.get("ok") and not src.get("complete", True)
    ]

    total_hits = gateway_total + access_total
    if total_hits > 0:
        status = "detected"
    elif failed_sources or incomplete_sources:
        status = "degraded"
    else:
        status = "clean"

    source_summary = {
        key: {
            "label": src["label"],
            "ok": bool(src.get("ok")),
            "complete": bool(src.get("complete", False)),
            "hit_count": _int(src.get("hit_count")),
            "error": src.get("error"),
        }
        for key, src in sources.items()
    }

    return {
        "schema": "artex_daily_scan_v1",
        "report_date": window.report_date,
        "generated_at": datetime.now(TIMEZONE).isoformat(timespec="seconds"),
        "window": {
            "start": window.start.isoformat(),
            "end": window.end.isoformat(),
            "start_ms": window.start_ms,
            "end_ms": window.end_ms,
            "label": window.label,
            "truncated_to_now": window.truncated_to_now,
        },
        "status": status,
        "partial": bool(failed_sources or incomplete_sources),
        "totals": {
            "gateway_hits": gateway_total,
            "tls_access_hits": access_total,
            "gateway_route_count": len(gateway_routes),
            "app_entry_count": len(app_entry_routes),
            "downstream_service_count": len(downstream_services),
            "source_ips": [ip for ip, _ in all_ips.most_common()],
            "user_agents": [ua for ua, _ in all_uas.most_common()],
        },
        "sources": source_summary,
        "failed_sources": failed_sources,
        "incomplete_sources": incomplete_sources,
        "gateway_routes": gateway_routes,
        "app_entry_routes": app_entry_routes,
        "downstream_services": downstream_services,
    }


def _format_code_counts(codes: dict[str, int]) -> str:
    if not codes:
        return "-"
    return ", ".join(f"{code}×{cnt}" for code, cnt in codes.items())


def render_feishu_markdown(report: dict[str, Any], *, archive_path: Path | None = None) -> str:
    status = report["status"]
    report_date = report["report_date"]
    window_label = report["window"]["label"]
    totals = report["totals"]
    sources = report["sources"]

    if status == "detected":
        header = f"🚨 **【ARTEX 每日渗透巡检】发现疑似攻击（{report_date}）**"
    elif status == "clean":
        header = f"✅ **【ARTEX 每日渗透巡检】未发现攻击（{report_date}）**"
    else:
        header = f"⚠️ **【ARTEX 每日渗透巡检】巡检数据源异常（{report_date}）**"

    lines = [
        header,
        f"- **巡检窗口**：{window_label}",
        f"- **巡检时间**：{report['generated_at']}",
    ]

    if report["failed_sources"]:
        warn_items = "；".join(f"{item['label']}（{item['error']}）" for item in report["failed_sources"])
        lines.append(f"- **⚠️ 数据源异常**：{warn_items}")
    if report["incomplete_sources"]:
        inc_items = "、".join(item["label"] for item in report["incomplete_sources"])
        lines.append(f"- **⚠️ 查询不完整**：{inc_items}（返回未完全覆盖，结果可能偏低）")

    if status == "clean":
        lines.append("- **巡检结论**：近 24 小时在生产 TLS `access` 及上海/北京 Istio 网关均未发现 ARTEX 渗透特征（0 命中）。")
        lines.append("")
        lines.append("**已核验数据源**")
        for src in sources.values():
            lines.append(f"- {src['label']}：正常（0 命中）")
        if archive_path is not None:
            lines.append(f"\n本地归档：`{archive_path}`")
        return "\n".join(lines)

    if status == "degraded":
        lines.append("- **巡检结论**：部分数据源查询失败或结果不完整，**无法确认今日无 ARTEX 攻击**，请检查上述异常后重跑。")
        lines.append("")
        lines.append("**数据源核验状态**")
        for src in sources.values():
            if src["ok"]:
                flag = "正常" if src["complete"] else "结果不完整"
                lines.append(f"- {src['label']}：{flag}（{src['hit_count']} 命中）")
            else:
                lines.append(f"- {src['label']}：失败 — {src['error']}")
        if archive_path is not None:
            lines.append(f"\n本地归档：`{archive_path}`")
        return "\n".join(lines)

    # status == "detected"
    ips_str = "、".join(f"`{_escape_md_inline(ip)}`" for ip in totals["source_ips"][:8]) or "-"
    uas_str = "、".join(f"`{_escape_md_inline(ua)}`" for ua in totals["user_agents"][:5]) or "-"
    lines.extend(
        [
            f"- **命中总览**：Istio 网关 **{totals['gateway_hits']}** 次 / TLS `access` **{totals['tls_access_hits']}** 次",
            f"- **来源 IP**：{ips_str}",
            f"- **UA 特征**：{uas_str}",
            "",
            "**一、被攻击线路（入口 → 网关路由 → 上游服务）**",
        ]
    )

    if report["gateway_routes"]:
        for idx, route in enumerate(report["gateway_routes"][:8], start=1):
            route_ips = "、".join(f"`{_escape_md_inline(ip)}`" for ip in route["source_ips"][:4]) or "-"
            lines.append(
                f"{idx}. **`{_escape_md_inline(route['authority'])}`** → {route['cluster']} `{_escape_md_inline(route['gateway_app'])}` "
                f"/ 路由 `{_escape_md_inline(route['route_name'])}` → `{_escape_md_inline(route['upstream_service'])}`"
            )
            lines.append(
                f"   - 命中：**{route['hit_count']}** 次 | WAF：**{route['waf_status']}** | "
                f"时段：{route['first_at']} ~ {route['last_at']}"
            )
            rc_text = _format_code_counts(route["response_codes"])
            sc_text = _format_code_counts(route["status_codes"])
            code_summary = f"网关码 {rc_text}" + (f"（上游码 {sc_text}）" if sc_text != "-" else "")
            lines.append(f"   - 来源 IP：{route_ips} | 状态码：{code_summary}")
            if route["top_paths"]:
                path_bits = [
                    f"`{p['method']} {_escape_md_inline(_truncate_path(p['path'], 80))}` ({p['hit_count']}次)"
                    for p in route["top_paths"][:3]
                ]
                lines.append(f"   - Top 路径：{'；'.join(path_bits)}")
    elif report["app_entry_routes"]:
        for idx, route in enumerate(report["app_entry_routes"][:6], start=1):
            route_ips = "、".join(f"`{_escape_md_inline(ip)}`" for ip in route["source_ips"][:4]) or "-"
            lines.append(
                f"{idx}. **`{_escape_md_inline(route['host'])}`** → 应用 `{_escape_md_inline(route['service'])}`（{route['hit_count']} 次）"
            )
            lines.append(
                f"   - 时段：{route['first_at']} ~ {route['last_at']} | 来源 IP：{route_ips} | HTTP 码：{_format_code_counts(route['http_codes'])}"
            )
            if route["top_paths"]:
                path_bits = [
                    f"`{p['method']} {_escape_md_inline(_truncate_path(p['path'], 80))}` ({p['hit_count']}次)"
                    for p in route["top_paths"][:3]
                ]
                lines.append(f"   - Top 路径：{'；'.join(path_bits)}")
    else:
        lines.append("- （仅在内部下游服务日志捕获命中，详见下方穿透链路）")

    if report["downstream_services"]:
        lines.append("")
        lines.append("**二、穿透波及的内部下游服务（TLS access）**")
        for svc in report["downstream_services"][:6]:
            top_bit = ""
            if svc["top_paths"]:
                top_p = svc["top_paths"][0]
                top_bit = f" | Top: `{top_p['method']} {_escape_md_inline(_truncate_path(top_p['path'], 70))}` ({top_p['hit_count']}次)"
            lines.append(
                f"- `{_escape_md_inline(svc['service'])}`（`{_escape_md_inline(svc['host'])}`）：**{svc['hit_count']}** 次，"
                f"{svc['first_at']} ~ {svc['last_at']}{top_bit}"
            )

    lines.append("")
    lines.append("**三、关键核验证据（代表性日志样本）**")
    evidence_count = 0
    for route in report["gateway_routes"][:5]:
        for sample in route["samples"][:2]:
            waf_flag = "未过WAF" if sample["waf_bypassed"] else "过WAF"
            lines.append(
                f"- [{sample['time']}] `{_escape_md_inline(route['authority'])}` ({route['route_name']}) "
                f"`{sample['method']} {_escape_md_inline(_truncate_path(sample['path'], 95))}` | "
                f"码={sample['response_code']}/{sample['status_code']} | IP=`{_escape_md_inline(sample['source_ip'])}` | "
                f"UA=`{_escape_md_inline(sample['user_agent'])}` | {waf_flag} | reqId=`{_escape_md_inline(sample['request_id'])}`"
            )
            evidence_count += 1
            if evidence_count >= 6:
                break
        if evidence_count >= 6:
            break

    for svc in report["downstream_services"][:3]:
        for sample in svc["samples"][:1]:
            lines.append(
                f"- [{sample['time']}] 下游 `{_escape_md_inline(svc['service'])}` "
                f"`{sample['method']} {_escape_md_inline(_truncate_path(sample['path'], 85))}` | "
                f"HTTP={sample['http_code']} | UA=`{_escape_md_inline(sample['user_agent'])}` | trace=`{_escape_md_inline(sample['trace_id'])}`"
            )
            evidence_count += 1

    if evidence_count == 0:
        for route in report["app_entry_routes"][:4]:
            for sample in route["samples"][:2]:
                lines.append(
                    f"- [{sample['time']}] `{_escape_md_inline(route['host'])}` → `{_escape_md_inline(route['service'])}` "
                    f"`{sample['method']} {_escape_md_inline(_truncate_path(sample['path'], 85))}` | "
                    f"HTTP={sample['http_code']} | IP=`{_escape_md_inline(sample['source_ip'])}` | "
                    f"UA=`{_escape_md_inline(sample['user_agent'])}` | trace=`{_escape_md_inline(sample['trace_id'])}`"
                )

    lines.append("")
    lines.append("**数据源核验**")
    for src in sources.values():
        if src["ok"]:
            lines.append(f"- {src['label']}：正常（{src['hit_count']} 命中）")
        else:
            lines.append(f"- {src['label']}：失败 — {src['error']}")

    if archive_path is not None:
        lines.append(f"\n完整归档：`{archive_path}`")

    rendered = "\n".join(lines)
    if len(rendered) > MAX_FEISHU_MARKDOWN_CHARS:
        suffix = "\n\n（消息超出长度上限已截断，完整线路与证据请查看本地归档文件）"
        rendered = rendered[: MAX_FEISHU_MARKDOWN_CHARS - len(suffix)] + suffix
    return rendered


def render_archive_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# ARTEX 每日渗透巡检报告（{report['report_date']}）",
        "",
        f"- **状态**：`{report['status']}`" + ("（存在数据源异常/不完整）" if report["partial"] else ""),
        f"- **巡检窗口**：{report['window']['label']}",
        f"- **生成时间**：{report['generated_at']}",
        f"- **网关总命中**：{report['totals']['gateway_hits']}",
        f"- **TLS access 总命中**：{report['totals']['tls_access_hits']}",
        f"- **来源 IP**：{', '.join(report['totals']['source_ips']) or '-'}",
        f"- **UA 变体**：{', '.join(report['totals']['user_agents']) or '-'}",
        "",
        "## 数据源状态",
        "",
        "| 数据源 | 状态 | 完整性 | 命中数 | 错误 |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for src in report["sources"].values():
        lines.append(
            f"| {src['label']} | {'OK' if src['ok'] else 'FAILED'} | "
            f"{'complete' if src['complete'] else 'incomplete'} | {src['hit_count']} | {src['error'] or '-'} |"
        )

    if report["gateway_routes"]:
        lines.extend(["", "## 一、被攻击网关线路", ""])
        for idx, route in enumerate(report["gateway_routes"], start=1):
            lines.extend(
                [
                    f"### {idx}. {route['route_display']}",
                    "",
                    f"- **命中数**：{route['hit_count']}（{route['waf_status']}）",
                    f"- **时间窗**：{route['first_at']} ~ {route['last_at']}",
                    f"- **来源 IP**：{', '.join(route['source_ips']) or '-'}",
                    f"- **UA 变体**：{', '.join(route['user_agents']) or '-'}",
                    f"- **网关响应码**：{_format_code_counts(route['response_codes'])}",
                    f"- **上游状态码**：{_format_code_counts(route['status_codes'])}",
                    "",
                ]
            )
            if route["top_paths"]:
                lines.extend(["**Top 探测路径**", ""])
                for p in route["top_paths"]:
                    sample_bit = ""
                    if p.get("sample_full_path") and p["sample_full_path"] != p["path"]:
                        sample_bit = f"（样本：`{p['sample_full_path']}`）"
                    lines.append(
                        f"- `{p['method']} {p['path']}` — **{p['hit_count']}** 次{sample_bit}"
                    )
                lines.append("")
            if route["samples"]:
                lines.extend(["**代表性日志证据**", ""])
                for s in route["samples"]:
                    lines.append(
                        f"- `[{s['time']}]` `{s['method']} {s['path']}` | "
                        f"码={s['response_code']}/{s['status_code']} | IP=`{s['source_ip']}` | "
                        f"UA=`{s['user_agent']}` | reqId=`{s['request_id']}` | "
                        f"WAF={'绕过' if s['waf_bypassed'] else '经过'}"
                    )
                lines.append("")

    if report["app_entry_routes"]:
        lines.extend(["## 二、应用入口线路（TLS access）", ""])
        for route in report["app_entry_routes"]:
            lines.append(
                f"- `{route['host']}` → `{route['service']}`：**{route['hit_count']}** 次 "
                f"({route['first_at']} ~ {route['last_at']}) | IP={', '.join(route['source_ips']) or '-'} | "
                f"HTTP={_format_code_counts(route['http_codes'])}"
            )
            for p in route["top_paths"][:5]:
                lines.append(f"  - `{p['method']} {p['path']}` ({p['hit_count']} 次)")
            for s in route["samples"]:
                lines.append(
                    f"  - 证据 `[{s['time']}]` `{s['method']} {s['path']}` | trace=`{s['trace_id']}` | "
                    f"IP=`{s['source_ip']}` | UA=`{s['user_agent']}`"
                )
        lines.append("")

    if report["downstream_services"]:
        lines.extend(["## 三、穿透波及下游服务（TLS access）", ""])
        for svc in report["downstream_services"]:
            lines.append(
                f"- `{svc['service']}`（`{svc['host']}`）：**{svc['hit_count']}** 次 "
                f"({svc['first_at']} ~ {svc['last_at']}) | HTTP={_format_code_counts(svc['http_codes'])}"
            )
            for p in svc["top_paths"][:5]:
                lines.append(f"  - `{p['method']} {p['path']}` ({p['hit_count']} 次)")
            for s in svc["samples"]:
                lines.append(
                    f"  - 证据 `[{s['time']}]` `{s['method']} {s['path']}` | trace=`{s['trace_id']}` | UA=`{s['user_agent']}`"
                )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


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


def write_archive(report: dict[str, Any], *, archive_dir: Path = ARCHIVE_DIR, suffix: str = "") -> tuple[Path, Path]:
    base_name = f"artex-{report['report_date']}{suffix}"
    md_path = archive_dir / f"{base_name}.md"
    json_path = archive_dir / f"{base_name}.json"
    _atomic_write_text(md_path, render_archive_markdown(report), mode=0o644)
    _atomic_write_text(json_path, json.dumps(report, ensure_ascii=False, indent=2) + "\n", mode=0o644)
    return md_path, json_path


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
            err_type = err.get("type") if isinstance(err, dict) else None
            err_code = err.get("code") if isinstance(err, dict) else None
            err_msg = err.get("message") if isinstance(err, dict) else None
            detail = " / ".join(str(x) for x in (err_type, err_code, err_msg) if x)
            if not detail:
                first_line = next(
                    (
                        line.strip()
                        for line in f"{proc.stderr}\n{proc.stdout}".splitlines()
                        if line.strip() and not line.strip().startswith("[lark-cli] [WARN]")
                    ),
                    "",
                )
                safe_line = re.sub(r"(?i)(token|secret|bearer)\s*[:=]?\s*\S+", r"\1=<redacted>", first_line)[:120]
                detail = f"exit={proc.returncode}" + (f": {safe_line}" if safe_line else "")
            raise DeliveryError(
                f"飞书消息发送失败{f'（{detail}）' if detail else ''}",
                uncertain=False,
            )

        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        return {
            "ok": True,
            "dry_run": bool(payload.get("dry_run", dry_run)),
            "identity": payload.get("identity", "bot"),
            "message_id": data.get("message_id"),
            "chat_id": data.get("chat_id"),
            "create_time": data.get("create_time"),
        }


def _parse_json_envelope(text: str) -> dict[str, Any] | None:
    raw = (text or "").strip()
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except ValueError:
        pass
    start = raw.find("{")
    if start >= 0:
        try:
            parsed = json.loads(raw[start:])
            return parsed if isinstance(parsed, dict) else None
        except ValueError:
            return None
    return None


def make_idempotency_key(report_date: str, markdown: str, *, salt: str = "") -> str:
    digest = hashlib.sha256(f"{report_date}\n{salt}\n{markdown}".encode()).hexdigest()[:12]
    compact_date = report_date.replace("-", "")
    return f"artex-{compact_date}-{digest}"


def load_delivery_record(report_date: str, *, delivery_dir: Path = DELIVERY_DIR) -> dict[str, Any] | None:
    path = delivery_dir / f"{report_date}.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def save_delivery_record(
    report_date: str,
    record: dict[str, Any],
    *,
    delivery_dir: Path = DELIVERY_DIR,
) -> Path:
    path = delivery_dir / f"{report_date}.json"
    _atomic_write_text(path, json.dumps(record, ensure_ascii=False, indent=2) + "\n", mode=0o600)
    return path


def run_monitor(
    *,
    window: ScanWindow,
    tls_client: TlsAccessClient,
    grafana_client: GrafanaGatewayClient | None,
    grafana_init_error: str | None = None,
    notifier: LarkNotifier | None = None,
    archive_dir: Path = ARCHIVE_DIR,
    delivery_dir: Path = DELIVERY_DIR,
    runtime_dir: Path = RUNTIME_DIR,
    dry_run: bool = False,
    no_send: bool = False,
    force_send: bool = False,
) -> tuple[dict[str, Any], int]:
    runtime_dir.mkdir(parents=True, exist_ok=True)
    lock_path = runtime_dir / "run.lock"
    with lock_path.open("w", encoding="utf-8") as lock_file:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "already_running", "report_date": window.report_date}, 0

        report = collect_scan_data(
            window,
            tls_client=tls_client,
            grafana_client=grafana_client,
            grafana_init_error=grafana_init_error,
        )
        suffix = "-preview" if dry_run else ""
        md_path, json_path = write_archive(report, archive_dir=archive_dir, suffix=suffix)
        feishu_markdown = render_feishu_markdown(report, archive_path=md_path)

        delivery: dict[str, Any] = {
            "report_date": window.report_date,
            "scan_status": report["status"],
            "archive_md": str(md_path),
            "archive_json": str(json_path),
            "markdown_sha256": hashlib.sha256(feishu_markdown.encode("utf-8")).hexdigest(),
        }

        if no_send or notifier is None:
            delivery["status"] = "skipped_no_send"
            exit_code = 2 if report["partial"] else 0
            return {**delivery, "report": report, "feishu_markdown": feishu_markdown}, exit_code

        use_formal_ledger = window.is_formal_daily and not dry_run
        existing = load_delivery_record(window.report_date, delivery_dir=delivery_dir) if use_formal_ledger else None
        if use_formal_ledger and not force_send and existing is not None:
            prev_status = existing.get("status")
            if prev_status == "sent":
                delivery["status"] = "already_sent"
                delivery["message_id"] = existing.get("message_id")
                exit_code = 2 if report["partial"] else 0
                return {**delivery, "report": report, "feishu_markdown": feishu_markdown}, exit_code
            if prev_status == "delivery_unknown":
                delivery["status"] = "blocked_delivery_unknown"
                delivery["error"] = "前次飞书发送结果未知，未自动重发；核对飞书后可加 --force-send 补发"
                return {**delivery, "report": report, "feishu_markdown": feishu_markdown}, 2

        salt = datetime.now(TIMEZONE).isoformat() if (force_send or not use_formal_ledger) else ""
        idem_key = make_idempotency_key(window.report_date, feishu_markdown, salt=salt)
        delivery["idempotency_key"] = idem_key
        delivery["recipient_open_id"] = notifier.recipient_open_id
        delivery["formal_daily"] = use_formal_ledger

        try:
            sent = notifier.send_markdown(feishu_markdown, idempotency_key=idem_key, dry_run=dry_run)
        except DeliveryError as exc:
            delivery["status"] = "delivery_unknown" if exc.uncertain else "failed"
            delivery["error"] = str(exc)
            delivery["attempted_at"] = datetime.now(TIMEZONE).isoformat(timespec="seconds")
            if use_formal_ledger:
                save_delivery_record(window.report_date, delivery, delivery_dir=delivery_dir)
            elif not dry_run:
                save_delivery_record(f"{window.report_date}-manual", delivery, delivery_dir=delivery_dir)
            return {**delivery, "report": report, "feishu_markdown": feishu_markdown}, 1

        delivery["status"] = "dry_run" if dry_run else "sent"
        delivery["message_id"] = sent.get("message_id")
        delivery["chat_id"] = sent.get("chat_id")
        delivery["sent_at"] = datetime.now(TIMEZONE).isoformat(timespec="seconds")
        if use_formal_ledger:
            save_delivery_record(window.report_date, delivery, delivery_dir=delivery_dir)
        elif not dry_run:
            save_delivery_record(f"{window.report_date}-manual", delivery, delivery_dir=delivery_dir)

        exit_code = 2 if report["partial"] else 0
        return {**delivery, "report": report, "feishu_markdown": feishu_markdown}, exit_code


def _resolve_binary(explicit: str | None, name: str) -> str:
    if explicit:
        return explicit
    found = shutil.which(name)
    return found or name


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", help="巡检目标日期 YYYY-MM-DD（默认当天，扫描前日 12:00 至当日 12:00）")
    parser.add_argument("--start", help="自定义窗口起点（ISO-8601，需与 --end 同用）")
    parser.add_argument("--end", help="自定义窗口终点（ISO-8601，需与 --start 同用）")
    parser.add_argument("--recipient", default=DEFAULT_RECIPIENT_OPEN_ID, help="飞书接收人 open_id")
    parser.add_argument("--ve", help="ve 可执行文件路径")
    parser.add_argument("--ve-profile", default=DEFAULT_VE_PROFILE, help="ve volclog profile")
    parser.add_argument("--lark-cli", help="lark-cli 可执行文件路径")
    parser.add_argument("--mcp-config", default=str(DEFAULT_MCP_CONFIG), help="Grafana MCP 配置文件路径")
    parser.add_argument("--dry-run", action="store_true", help="真实扫描并执行 lark-cli --dry-run，不实际发送")
    parser.add_argument("--no-send", action="store_true", help="仅扫描和归档，不发送飞书消息")
    parser.add_argument("--force-send", action="store_true", help="忽略当日已发送记录，强制重新发送")
    parser.add_argument("--print-message", action="store_true", help="同时将飞书消息正文输出到 stderr")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        window = resolve_window(date_str=args.date, start_iso=args.start, end_iso=args.end)
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 1

    tls_client = TlsAccessClient(
        ve_binary=_resolve_binary(args.ve, "ve"),
        profile=args.ve_profile,
    )
    grafana_client: GrafanaGatewayClient | None = None
    grafana_error: str | None = None
    try:
        g_url, g_token = load_grafana_config(mcp_config_path=Path(args.mcp_config))
        grafana_client = GrafanaGatewayClient(base_url=g_url, token=g_token)
    except ScanError as exc:
        grafana_error = str(exc)

    notifier: LarkNotifier | None = None
    if not args.no_send:
        try:
            notifier = LarkNotifier(
                lark_cli_binary=_resolve_binary(args.lark_cli, "lark-cli"),
                recipient_open_id=args.recipient,
            )
        except ValueError as exc:
            if grafana_client is not None:
                grafana_client.close()
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
            return 1

    try:
        outcome, code = run_monitor(
            window=window,
            tls_client=tls_client,
            grafana_client=grafana_client,
            grafana_init_error=grafana_error,
            notifier=notifier,
            dry_run=args.dry_run,
            no_send=args.no_send,
            force_send=args.force_send,
        )
    finally:
        if grafana_client is not None:
            grafana_client.close()

    if args.print_message and "feishu_markdown" in outcome:
        print(outcome["feishu_markdown"], file=sys.stderr)

    summary = {
        "report_date": outcome.get("report_date"),
        "window": outcome.get("report", {}).get("window", {}).get("label"),
        "scan_status": outcome.get("scan_status"),
        "delivery_status": outcome.get("status"),
        "gateway_hits": outcome.get("report", {}).get("totals", {}).get("gateway_hits"),
        "tls_access_hits": outcome.get("report", {}).get("totals", {}).get("tls_access_hits"),
        "message_id": outcome.get("message_id"),
        "archive_md": outcome.get("archive_md"),
        "error": outcome.get("error"),
    }
    print(json.dumps(summary, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

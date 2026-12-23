"""Hourly security scan across TLS access & Istio gateway logs with Feishu reporting.

Monitors:
1. ARTEX penetration signatures (gateway routes, app entry, downstream propagation).
2. All-service scanner / vulnerability / exploit / path-traversal / 4xx burst activity
   (separated into external attacks/scans vs internal security tests).
3. Dedicated `pay-service` payment callback report (3rdgate `/pay-service-notify/` +
   `pay-service` external `/pay-service/notification/` traffic, attacks, and errors).
"""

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
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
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
BYPASS_PROXY_SUFFIXES = (".aihuishou.com", ".volces.com")

# ---------------------------------------------------------------------------
# 1. ARTEX dedicated queries (preserved verbatim for backward compatibility)
# ---------------------------------------------------------------------------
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

# ---------------------------------------------------------------------------
# 2. All-service scanner / exploit / traversal / 4xx burst queries
# ---------------------------------------------------------------------------
SCANNER_UA_PREFIXES = (
    "gobuster*",
    "nmap*",
    "sqlmap*",
    "nikto*",
    "nuclei*",
    "zgrab*",
    "masscan*",
    "dirsearch*",
    "ffuf*",
    "acunetix*",
    "awvs*",
    "appscan*",
    "xray*",
    "nessus*",
    "censys*",
    "shodan*",
    "fofa*",
    "wpscan*",
    "burp*",
    "hydra*",
    "leakix*",
    "paloaltonetworks*",
    "cortex-xpanse*",
    "internetmeasurement*",
    "l9explore*",
    "l9tcpid*",
    "feroxbuster*",
    "goby*",
    "afrog*",
    "cyberconvoyscout*",
    "dirbuster*",
    "netsparker*",
    "qualys*",
    "openvas*",
    "w3af*",
    "arachni*",
    "metasploit*",
    "driftnet*",
    "onyphe*",
    "binaryedge*",
    "ahs-security-test*",
    "jdaipts*",
)


def _lucene_or(field: str, terms: tuple[str, ...]) -> str:
    return "(" + " OR ".join(f"{field}: {term}" for term in terms) + ")"


EXPLOIT_PATH_LUCENE_TERMS = (
    "%252e*",
    "..%252f*",
    "%2e%2e*",
    "..%2f*",
    '"wp-login"',
    '"wp-admin"',
    '"wp-includes"',
    '"phpinfo"',
    '"phpmyadmin"',
    '"xmlrpc.php"',
    '"cgi-bin"',
    '"etc/passwd"',
    '"win.ini"',
    '"jndi:"',
    '"boaform"',
    '"HNAP1"',
    '"geoserver"',
    '"druid"',
    '"nacos"',
    '"solr"',
    '"hudson"',
    '"actuator/env"',
    '"actuator/heapdump"',
    '"actuator/mappings"',
    '"actuator/beans"',
    '"actuator/gateway"',
    '"actuator/jolokia"',
    '"actuator/configprops"',
    '"actuator/shutdown"',
    '"stats/prometheus"',
    '"swagger"',
    '"api-docs"',
    '".env"',
    '".git"',
)

# RE2-safe regex (no PCRE non-capturing groups)
EXPLOIT_PATH_RE2 = (
    r"(\.\./|\.\.%2f|\.\.%252f|%2e%2e|%252e|"
    r"/(\.env|\.git|wp-login|wp-admin|wp-includes|phpinfo|phpmyadmin|xmlrpc\.php|"
    r"cgi-bin|etc/passwd|boaform|hnap1|geoserver|druid|nacos|solr|hudson|swagger|"
    r"v[0-9]/api-docs|stats/prometheus|"
    r"actuator/(env|heapdump|mappings|beans|gateway|jolokia|configprops|shutdown))|"
    r"win\.ini|jndi:|union(\+|%20| )+select)"
)

GATEWAY_SCANNER_UA_QUERY = (
    f"{_lucene_or('user_agent', SCANNER_UA_PREFIXES)} | "
    "SELECT app, authority, route_name, upstream_cluster, user_agent, "
    "split_part(x_forwarded_for, ',', 1) AS client_ip, "
    "response_code, status_code, count(*) AS cnt, "
    "count_if(waf_trace_id IS NULL OR waf_trace_id = '' OR waf_trace_id = 'null' "
    "OR waf_trace_id = '-') AS no_waf_cnt, "
    "min(__time__) AS first_ms, max(__time__) AS last_ms, "
    "arbitrary(method) AS sample_method, arbitrary(path) AS sample_path, "
    "arbitrary(request_id) AS sample_request_id, arbitrary(start_time) AS sample_time "
    "GROUP BY 1, 2, 3, 4, 5, 6, 7, 8 "
    "ORDER BY cnt DESC LIMIT 100"
)

TLS_ACCESS_SCANNER_UA_QUERY = (
    f"{_lucene_or('userAgent', SCANNER_UA_PREFIXES)} | "
    "SELECT topic, host, userAgent, split_part(xForwardedFor, ',', 1) AS client_ip, "
    "httpMethod, httpCode, count(*) AS cnt, "
    "min(requestTime) AS first_t, max(requestTime) AS last_t, "
    "arbitrary(path) AS sample_path, arbitrary(responseCode) AS sample_response_code, "
    "arbitrary(requestId) AS sample_request_id, arbitrary(trace) AS sample_trace, "
    "arbitrary(requestTime) AS sample_time "
    "GROUP BY 1, 2, 3, 4, 5, 6 "
    "ORDER BY cnt DESC LIMIT 100"
)

GATEWAY_EXPLOIT_PATH_QUERY = (
    f"{_lucene_or('path', EXPLOIT_PATH_LUCENE_TERMS)} | "
    "SELECT app, authority, route_name, upstream_cluster, method, "
    "split_part(path, '?', 1) AS base_path, response_code, status_code, "
    "count(*) AS cnt, "
    "approx_distinct(split_part(x_forwarded_for, ',', 1)) AS uniq_ip, "
    "count_if(waf_trace_id IS NULL OR waf_trace_id = '' OR waf_trace_id = 'null' "
    "OR waf_trace_id = '-') AS no_waf_cnt, "
    "min(__time__) AS first_ms, max(__time__) AS last_ms, "
    "arbitrary(split_part(x_forwarded_for, ',', 1)) AS sample_ip, "
    "arbitrary(user_agent) AS sample_ua, arbitrary(path) AS sample_path, "
    "arbitrary(request_id) AS sample_request_id, arbitrary(start_time) AS sample_time "
    "WHERE (user_agent IS NULL OR NOT regexp_like(lower(user_agent), '^(kube-probe|vm_promscrape)')) "
    f"AND regexp_like(lower(path), '{EXPLOIT_PATH_RE2}') "
    "GROUP BY 1, 2, 3, 4, 5, 6, 7, 8 "
    "ORDER BY CASE WHEN regexp_like(lower(base_path), '(\\.\\./|\\.\\.%2f|\\.\\.%252f|%2e%2e|%252e)') THEN 1 ELSE 0 END DESC, "
    "cnt DESC LIMIT 120"
)

TLS_ACCESS_EXPLOIT_PATH_QUERY = (
    f"{_lucene_or('path', EXPLOIT_PATH_LUCENE_TERMS)} | "
    "SELECT topic, host, httpMethod, split_part(path, '?', 1) AS base_path, httpCode, "
    "count(*) AS cnt, approx_distinct(split_part(xForwardedFor, ',', 1)) AS uniq_ip, "
    "min(requestTime) AS first_t, max(requestTime) AS last_t, "
    "arbitrary(split_part(xForwardedFor, ',', 1)) AS sample_ip, "
    "arbitrary(userAgent) AS sample_ua, arbitrary(path) AS sample_path, "
    "arbitrary(trace) AS sample_trace, arbitrary(requestId) AS sample_request_id, "
    "arbitrary(requestTime) AS sample_time "
    "WHERE (userAgent IS NULL OR NOT regexp_like(lower(userAgent), '^(kube-probe|vm_promscrape)')) "
    f"AND regexp_like(lower(path), '{EXPLOIT_PATH_RE2}') "
    "GROUP BY 1, 2, 3, 4, 5 "
    "ORDER BY CASE WHEN regexp_like(lower(base_path), '(\\.\\./|\\.\\.%2f|\\.\\.%252f|%2e%2e|%252e)') THEN 1 ELSE 0 END DESC, "
    "cnt DESC LIMIT 120"
)

GATEWAY_4XX_BURST_QUERY = (
    "(response_code: 404 OR response_code: 403 OR response_code: 405) | "
    "SELECT split_part(x_forwarded_for, ',', 1) AS client_ip, "
    "app, authority, upstream_cluster, response_code, "
    "count(*) AS cnt, approx_distinct(split_part(path, '?', 1)) AS uniq_paths, "
    "count_if(waf_trace_id IS NULL OR waf_trace_id = '' OR waf_trace_id = 'null' "
    "OR waf_trace_id = '-') AS no_waf_cnt, "
    "min(__time__) AS first_ms, max(__time__) AS last_ms, "
    "arbitrary(user_agent) AS sample_ua, arbitrary(path) AS sample_path, "
    "arbitrary(request_id) AS sample_request_id, arbitrary(start_time) AS sample_time "
    "WHERE x_forwarded_for IS NOT NULL AND x_forwarded_for <> '' AND x_forwarded_for <> '-' "
    "GROUP BY 1, 2, 3, 4, 5 "
    "HAVING approx_distinct(split_part(path, '?', 1)) >= 15 AND count(*) >= 30 "
    "ORDER BY uniq_paths DESC LIMIT 50"
)

# ---------------------------------------------------------------------------
# 3. Dedicated pay-service payment callback queries
# ---------------------------------------------------------------------------
TLS_ACCESS_PAY_CALLBACK_SUMMARY_QUERY = (
    'topic: "pay-service" AND NOT host: "pay-service.java-service.svc.cluster.local:8080" | '
    "SELECT host, httpMethod, split_part(path, '?', 1) AS base_path, httpCode, "
    "count(*) AS cnt, approx_distinct(split_part(xForwardedFor, ',', 1)) AS uniq_ip, "
    "arbitrary(userAgent) AS sample_ua, "
    "min(requestTime) AS first_t, max(requestTime) AS last_t "
    "GROUP BY 1, 2, 3, 4 "
    "ORDER BY cnt DESC LIMIT 80"
)

TLS_ACCESS_PAY_CALLBACK_ANOMALY_QUERY = (
    'topic: "pay-service" AND NOT host: "pay-service.java-service.svc.cluster.local:8080" | '
    "SELECT host, httpMethod, path, httpCode, responseCode, "
    "split_part(xForwardedFor, ',', 1) AS client_ip, userAgent, "
    "count(*) AS cnt, min(requestTime) AS first_t, max(requestTime) AS last_t, "
    "arbitrary(trace) AS sample_trace, arbitrary(requestId) AS sample_request_id "
    "WHERE CAST(httpCode AS BIGINT) >= 400 "
    "OR httpMethod <> 'POST' "
    "OR strpos(lower(path), '..') > 0 "
    "OR strpos(lower(path), '%2e') > 0 "
    "OR strpos(lower(path), '%252e') > 0 "
    "OR strpos(lower(path), '%252f') > 0 "
    "OR strpos(lower(path), 'quickpay') > 0 "
    "OR strpos(lower(path), '/bank/refund') > 0 "
    "OR strpos(lower(path), 'testmch') > 0 "
    "OR NOT regexp_like(lower(path), '^/pay-service/notification/') "
    "OR ("
    "NOT regexp_like(lower(userAgent), '^(apache-httpclient|java/|mozilla/4\\.0|okhttp|go-http-client)') "
    "AND NOT regexp_like(lower(path), '(tradepay/page/|return-url-adapter)')"
    ") "
    "GROUP BY 1, 2, 3, 4, 5, 6, 7 "
    "ORDER BY cnt DESC LIMIT 100"
)

GATEWAY_PAY_NOTIFY_ANOMALY_QUERY = (
    'path: "/pay-service-notify/" AND ('
    "NOT method: POST OR response_code >= 400 OR NOT status_code: 200 "
    "OR path: %252e* OR path: ..%252f* OR path: %2e%2e* OR path: ..%2f* "
    "OR path: TESTMCH OR path: quickPay "
    "OR user_agent: artex* OR user_agent: gobuster* OR user_agent: nmap* "
    "OR user_agent: sqlmap* OR user_agent: curl* OR user_agent: python* "
    "OR user_agent: ahs-security-test*) | "
    "SELECT app, authority, route_name, upstream_cluster, method, path, "
    "response_code, status_code, "
    "split_part(x_forwarded_for, ',', 1) AS client_ip, user_agent, "
    "count(*) AS cnt, "
    "count_if(waf_trace_id IS NULL OR waf_trace_id = '' OR waf_trace_id = 'null' "
    "OR waf_trace_id = '-') AS no_waf_cnt, "
    "min(__time__) AS first_ms, max(__time__) AS last_ms, "
    "arbitrary(request_id) AS sample_request_id, arbitrary(start_time) AS sample_time "
    "GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 "
    "ORDER BY cnt DESC LIMIT 100"
)

GATEWAY_PAY_PROBE_QUERY = (
    'path: "pay-service" AND ('
    "NOT method: POST OR response_code >= 400 "
    "OR path: %252e* OR path: ..%252f* OR path: %2e%2e* OR path: ..%2f*) | "
    "SELECT app, authority, route_name, upstream_cluster, method, "
    "split_part(path, '?', 1) AS base_path, response_code, status_code, "
    "split_part(x_forwarded_for, ',', 1) AS client_ip, user_agent, "
    "count(*) AS cnt, "
    "count_if(waf_trace_id IS NULL OR waf_trace_id = '' OR waf_trace_id = 'null' "
    "OR waf_trace_id = '-') AS no_waf_cnt, "
    "min(__time__) AS first_ms, max(__time__) AS last_ms, "
    "arbitrary(path) AS sample_path, arbitrary(request_id) AS sample_request_id, "
    "arbitrary(start_time) AS sample_time "
    "GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 "
    "ORDER BY cnt DESC LIMIT 80"
)

# ---------------------------------------------------------------------------
# Classification rules & display constants
# ---------------------------------------------------------------------------
INTERNAL_TEST_UA_TOKENS = ("ahs-security-test", "jdaipts")
DISTINCT_ID_RE = re.compile(r"distinctId/\([^)]*\)", re.IGNORECASE)
GENUINE_SCANNER_UA_RE = re.compile(
    r"(?<![A-Za-z0-9])("
    r"artex|gobuster|nmap|sqlmap|nikto|nuclei|zgrab|masscan|dirsearch|ffuf|"
    r"acunetix|awvs|appscan|xray|nessus|censys[a-z0-9_-]*|shodan|fofa|wpscan|"
    r"burp(?:suite)?|hydra|leakix|palo\s*alto|paloaltonetworks|cortex-xpanse|"
    r"internetmeasurement|l9explore|l9tcpid|feroxbuster|goby|afrog|"
    r"cyberconvoyscout|dirbuster|netsparker|qualys|openvas|w3af|arachni|"
    r"metasploit|driftnet|onyphe|binaryedge|ahs-security-test[a-z0-9_-]*|jdaipts[a-z0-9_-]*"
    r")(?![A-Za-z0-9])",
    re.IGNORECASE,
)
PASSIVE_RECON_UA_TOKENS = (
    "zgrab",
    "censys",
    "shodan",
    "fofa",
    "paloaltonetworks",
    "cortex-xpanse",
    "internetmeasurement",
    "l9explore",
    "l9tcpid",
    "leakix",
    "driftnet",
    "onyphe",
    "binaryedge",
    "cyberconvoyscout",
)

PAY_CHANNEL_LABELS = {
    "baofu": "宝付 (baofu)",
    "allin-pay": "通联 (allin-pay)",
    "ping-an": "平安 (ping-an)",
    "jd": "京东支付 (jd)",
    "wechat": "微信支付 (wechat)",
    "alipay": "支付宝 (alipay)",
    "cpcn": "中金支付 (cpcn)",
    "tenpay": "财付通 (tenpay)",
    "ums": "银联商务 (ums)",
    "du-li-day": "独立日 (du-li-day)",
    "mucfc": "招联 (mucfc)",
    "account": "账户回调 (account)",
}

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_BADGE = {"critical": "🔴 高危", "high": "🟠 中高", "medium": "🟡 中危", "low": "⚪ 侦察"}
PAY_ANOMALY_RANK = {
    "path_traversal": 5,
    "forged_post": 4,
    "deprecated_or_fuzz": 3,
    "non_post_probe": 3,
    "gateway_probe": 2,
    "callback_error": 1,
}
PAY_ANOMALY_LABELS = {
    "path_traversal": "路径穿越绕过",
    "forged_post": "异常/疑似伪造 POST 回调",
    "deprecated_or_fuzz": "废弃/测试参数回调探测",
    "non_post_probe": "非 POST 枚举回调接口",
    "gateway_probe": "网关拦截 /pay-service 探测",
    "callback_error": "渠道回调业务报错",
}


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
    slot_key: str = ""
    mode: str = "hourly"

    @property
    def effective_slot_key(self) -> str:
        if self.slot_key:
            return self.slot_key
        if self.mode == "hourly":
            return self.end.strftime("%Y-%m-%d-%H")
        return self.report_date

    @property
    def is_formal_schedule(self) -> bool:
        return self.mode == "hourly" and not self.truncated_to_now and not self.custom_range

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
    def display_tag(self) -> str:
        if self.mode == "hourly":
            return f"{self.end.strftime('%Y-%m-%d')} {self.start.strftime('%H:%M')}~{self.end.strftime('%H:%M')}"
        if self.mode in {"rolling", "custom"}:
            return f"{self.start.strftime('%Y-%m-%d %H:%M')}~{self.end.strftime('%H:%M')}"
        return self.report_date

    @property
    def span_label(self) -> str:
        seconds = max(1, int((self.end - self.start).total_seconds()))
        if seconds % 3600 == 0:
            return f"近 {seconds // 3600} 小时"
        minutes = max(1, round(seconds / 60))
        return f"近 {minutes} 分钟"

    @property
    def label(self) -> str:
        base = f"{self.start.strftime('%Y-%m-%d %H:%M:%S')} ~ {self.end.strftime('%Y-%m-%d %H:%M:%S')} (Asia/Shanghai)"
        return f"{base}（截至执行时刻）" if self.truncated_to_now else base


def resolve_window(
    *,
    now: datetime | None = None,
    date_str: str | None = None,
    hours: int | None = None,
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
            slot_key=end.strftime("%Y-%m-%d-%H%M"),
            mode="custom",
        )

    if date_str:
        try:
            target_day = datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=TIMEZONE)
        except ValueError as exc:
            raise ValueError("日期格式必须为 YYYY-MM-DD") from exc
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
            slot_key=target_day.strftime("%Y-%m-%d"),
            mode="daily",
        )

    if hours is not None:
        if hours <= 0 or hours > 168:
            raise ValueError("--hours 必须是 1 到 168 之间的整数")
        start = current - timedelta(hours=hours)
        return ScanWindow(
            report_date=current.strftime("%Y-%m-%d"),
            start=start,
            end=current,
            truncated_to_now=False,
            custom_range=True,
            slot_key=current.strftime("%Y-%m-%d-%H%M"),
            mode="rolling",
        )

    # Default: previous completed 1-hour slot [HH-1:00:00, HH:00:00)
    scheduled_end = current.replace(minute=0, second=0, microsecond=0)
    scheduled_start = scheduled_end - timedelta(hours=1)
    return ScanWindow(
        report_date=scheduled_end.strftime("%Y-%m-%d"),
        start=scheduled_start,
        end=scheduled_end,
        truncated_to_now=False,
        custom_range=False,
        slot_key=scheduled_end.strftime("%Y-%m-%d-%H"),
        mode="hourly",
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


def _first_ip(value: Any) -> str:
    text = _clean_text(value, "-")
    if text == "-":
        return "-"
    first = text.split(",", 1)[0].strip()
    return first or "-"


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


def _service_short_name(upstream_service: str) -> str:
    text = _clean_text(upstream_service, "-")
    if text == "-":
        return "-"
    if " (" in text and text.endswith(")"):
        return text.split(" (", 1)[0].strip()
    return text


def _is_internal_host(host: str, xff: str) -> bool:
    host_clean = _clean_text(host, "")
    xff_clean = _clean_text(xff, "-")
    return ".svc.cluster.local" in host_clean or xff_clean == "-"


def _is_internal_security_test(user_agent: str) -> bool:
    ua_l = _clean_text(user_agent, "").lower()
    return any(tok in ua_l for tok in INTERNAL_TEST_UA_TOKENS)


def is_genuine_scanner_ua(user_agent: str) -> bool:
    """Verify UA truly contains a scanner signature (ignoring Base64 distinctId tokens)."""
    cleaned = DISTINCT_ID_RE.sub("", _clean_text(user_agent, ""))
    return bool(GENUINE_SCANNER_UA_RE.search(cleaned))


def _classify_scanner_ua(user_agent: str) -> tuple[str, str]:
    """Return (category_label, severity) for a scanner/red-team UA."""
    ua_l = _clean_text(user_agent, "").lower()
    if "artex" in ua_l:
        return "ARTEX 渗透", "critical"
    if _is_internal_security_test(ua_l):
        return "内部安全测试", "low"
    if any(tok in ua_l for tok in PASSIVE_RECON_UA_TOKENS):
        return "互联网资产侦察", "low"
    return "主动漏洞/目录扫描器", "high"


def classify_exploit_path(path: str, *, http_code: str = "") -> tuple[str, str]:
    """Return (category_label, severity) for an exploit/traversal/sensitive path."""
    p = _clean_text(path, "").lower()
    is_200 = _clean_text(http_code, "") == "200"
    if any(tok in p for tok in ("../", "..%2f", "..%252f", "%2e%2e", "%252e")):
        return "路径穿越/编码绕过", "critical" if is_200 else "high"
    if any(tok in p for tok in ("jndi:", "etc/passwd", "win.ini", "union select", "union%20select", "union+select")):
        return "注入/RCE/敏感读取", "critical" if is_200 else "high"
    if "/actuator/" in p or "/stats/prometheus" in p:
        return "Actuator/监控敏感端点", "critical" if is_200 else "high"
    if any(tok in p for tok in ("/.env", "/.git", "application.yml")):
        return "敏感文件/代码泄露", "critical" if is_200 else "high"
    if any(tok in p for tok in ("swagger", "api-docs", "/druid", "/nacos", "/geoserver", "/solr", "/hudson")):
        return "文档/控制台/组件探测", "high" if is_200 else "medium"
    return "CMS/Web漏洞路径探测", "medium"


def classify_pay_callback_channel(path: str) -> tuple[str, str]:
    """Return (channel_key, channel_label) for a pay-service callback path."""
    raw = _clean_text(path, "").split("?", 1)[0].strip()
    lower = raw.lower()
    for prefix in ("/pay-service/notification/", "/pay-service-notify/"):
        if lower.startswith(prefix):
            rest = raw[len(prefix) :].strip("/")
            seg = rest.split("/", 1)[0].lower() if rest else ""
            if seg in PAY_CHANNEL_LABELS:
                return seg, PAY_CHANNEL_LABELS[seg]
            if not seg:
                return "root_probe", "回调根路径/非标准路径"
            if any(tok in lower for tok in ("..", "%2e", "%252e", "%252f")):
                return "traversal_escape", "路径穿越逃逸路径"
            return seg, f"其他渠道 ({seg})"
    return "non_notification", "非回调路径 (/pay-service/*)"


def _normalize_pay_callback_path(path: str) -> str:
    raw = _clean_text(path, "").split("?", 1)[0].strip()
    if raw.lower().startswith("/pay-service-notify/"):
        return "/pay-service/notification/" + raw[len("/pay-service-notify/") :]
    return raw


def _is_legit_pay_browser_redirect(path: str, method: str, code: str, business_code: str) -> bool:
    p = _clean_text(path, "").lower()
    m = _clean_text(method, "").upper()
    c = _clean_text(code, "")
    bc = _clean_text(business_code, "-")
    return (
        m == "POST"
        and ("tradepay/page/" in p or "return-url-adapter" in p)
        and c in {"200", "302"}
        and bc in {"-", "200", "302"}
    )


def _is_internal_pay_rpc(authority: str, app: str, path: str, method: str, code: str, client_ip: str = "") -> bool:
    auth_l = _clean_text(authority, "").lower()
    path_l = _clean_text(path, "").lower()
    m = _clean_text(method, "").upper()
    c = _clean_text(code, "")
    ip = _clean_text(client_ip, "-")
    if (
        auth_l == "3rdgate-bi.aihuishou.com"
        and m == "POST"
        and c == "200"
        and path_l.startswith("/pay-service/decryption/")
        and _clean_text(app, "").lower() in {"east-west-gateway", "-", ""}
    ):
        return True
    # Internal east-west/service calls to non-notification pay-service endpoints without external client IP
    if (
        ip == "-"
        and m == "POST"
        and c == "200"
        and auth_l != "3rdgate.aihuishou.com"
        and not path_l.startswith("/pay-service/notification/")
        and not any(tok in path_l for tok in ("..", "%2e", "%252e", "%252f"))
    ):
        return True
    return False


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


def _should_bypass_proxy(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    if not host:
        return False
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    return any(host == suffix.lstrip(".") or host.endswith(suffix) for suffix in BYPASS_PROXY_SUFFIXES)


def _merge_no_proxy(existing: str) -> str:
    items = [entry.strip() for entry in existing.split(",") if entry.strip()]
    for required in ("localhost", "127.0.0.1", ".aihuishou.com", ".volces.com"):
        if required not in items:
            items.append(required)
    return ",".join(items)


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
    merged_no_proxy = _merge_no_proxy(env.get("NO_PROXY") or env.get("no_proxy") or "")
    env["NO_PROXY"] = merged_no_proxy
    env["no_proxy"] = merged_no_proxy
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
        output_base_dir: Path = ARCHIVE_DIR,
    ):
        self.ve_binary = ve_binary
        self.profile = profile
        self.topic_id = topic_id
        self.timeout_seconds = timeout_seconds
        self.output_base_dir = output_base_dir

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
        self.output_base_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="volclog-", dir=self.output_base_dir) as out_dir:
            cmd = [
                self.ve_binary,
                "volclog",
                "--profile",
                self.profile,
                "--output-dir",
                out_dir,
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
            if data is None:
                artifacts = body.get("artifacts")
                if isinstance(artifacts, list) and artifacts:
                    art_path_raw = artifacts[0].get("path") if isinstance(artifacts[0], dict) else None
                    if art_path_raw:
                        try:
                            art_payload = json.loads(Path(art_path_raw).read_text(encoding="utf-8"))
                            if isinstance(art_payload, dict):
                                data = art_payload.get("data") if isinstance(art_payload.get("data"), dict) else art_payload
                        except (OSError, ValueError):
                            raise ScanError("读取 TLS access 落盘结果失败") from None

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
            trust_env=not _should_bypass_proxy(self.base_url),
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


def _collect_tls_source(tls_client: TlsAccessClient, window: ScanWindow) -> dict[str, Any]:
    """Run all TLS access queries concurrently with bounded concurrency."""
    sem = threading.Semaphore(3)
    specs = {
        "artex_primary": TLS_ACCESS_PRIMARY_QUERY,
        "scanner_ua": TLS_ACCESS_SCANNER_UA_QUERY,
        "exploit_paths": TLS_ACCESS_EXPLOIT_PATH_QUERY,
        "pay_summary": TLS_ACCESS_PAY_CALLBACK_SUMMARY_QUERY,
        "pay_anomalies": TLS_ACCESS_PAY_CALLBACK_ANOMALY_QUERY,
    }

    def _run_one(query_sql: str) -> tuple[list[dict[str, Any]], bool, str | None]:
        with sem:
            try:
                rows, comp = tls_client.query(query_sql, window)
                return rows, comp, None
            except ScanError as exc:
                return [], False, str(exc)

    results: dict[str, tuple[list[dict[str, Any]], bool, str | None]] = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {name: pool.submit(_run_one, sql) for name, sql in specs.items()}
        for name, fut in futures.items():
            results[name] = fut.result()

    primary_rows, primary_complete, primary_err = results["artex_primary"]
    top_paths: list[dict[str, Any]] = []
    paths_complete = True
    paths_err: str | None = None
    artex_hits = sum(_int(r.get("cnt")) for r in primary_rows)
    if primary_err is None and artex_hits > 0:
        top_paths, paths_complete, paths_err = _run_one(TLS_ACCESS_TOP_PATHS_QUERY)

    errors: list[str] = []
    for name, (_, _, err) in results.items():
        if err:
            errors.append(f"{name}: {err}")
    if paths_err:
        errors.append(f"artex_top_paths: {paths_err}")

    all_complete = all(comp for _, comp, err in results.values() if err is None) and paths_complete
    # If every query failed with the same error (e.g. auth/network), collapse to concise message
    unique_msgs = sorted({err for _, _, err in results.values() if err} | ({paths_err} if paths_err else set()))
    if len(unique_msgs) == 1 and len(errors) >= len(specs):
        error_summary: str | None = unique_msgs[0]
    elif errors:
        error_summary = "；".join(errors[:3])
    else:
        error_summary = None

    return {
        "label": "生产 TLS 应用访问日志 (access)",
        "ok": len(errors) == 0,
        "complete": len(errors) == 0 and all_complete,
        "error": error_summary,
        "hit_count": artex_hits,
        "rows": primary_rows,
        "top_paths": top_paths,
        "scanner_ua_rows": results["scanner_ua"][0],
        "exploit_path_rows": results["exploit_paths"][0],
        "pay_summary_rows": results["pay_summary"][0],
        "pay_anomaly_rows": results["pay_anomalies"][0],
    }


def _collect_gateway_source(
    grafana_client: GrafanaGatewayClient | None,
    grafana_init_error: str | None,
    source_label: str,
    uid: str,
    window: ScanWindow,
) -> dict[str, Any]:
    if grafana_client is None:
        return {
            "label": source_label,
            "uid": uid,
            "ok": False,
            "complete": False,
            "error": grafana_init_error or "Grafana 客户端未初始化",
            "hit_count": 0,
            "rows": [],
            "fallback_rows": [],
            "top_paths": [],
            "scanner_ua_rows": [],
            "exploit_path_rows": [],
            "burst_4xx_rows": [],
            "pay_notify_rows": [],
            "pay_probe_rows": [],
        }

    specs = {
        "artex_primary": GATEWAY_PRIMARY_QUERY,
        "artex_fallback": GATEWAY_FALLBACK_QUERY,
        "scanner_ua": GATEWAY_SCANNER_UA_QUERY,
        "exploit_paths": GATEWAY_EXPLOIT_PATH_QUERY,
        "burst_4xx": GATEWAY_4XX_BURST_QUERY,
        "pay_notify": GATEWAY_PAY_NOTIFY_ANOMALY_QUERY,
        "pay_probe": GATEWAY_PAY_PROBE_QUERY,
    }

    def _run_one(query_sql: str) -> tuple[list[dict[str, Any]], str | None]:
        try:
            return grafana_client.query(uid, query_sql, window), None
        except ScanError as exc:
            return [], str(exc)

    results: dict[str, tuple[list[dict[str, Any]], str | None]] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {name: pool.submit(_run_one, sql) for name, sql in specs.items()}
        for name, fut in futures.items():
            results[name] = fut.result()

    primary_rows, primary_err = results["artex_primary"]
    fallback_raw, _ = results["artex_fallback"]
    fallback_rows = filter_suspicious_fallback_rows(fallback_raw)
    primary_hits = sum(_int(r.get("cnt")) for r in primary_rows)
    fallback_hits = sum(_int(r.get("cnt")) for r in fallback_rows)

    top_paths: list[dict[str, Any]] = []
    top_paths_err: str | None = None
    if primary_err is None and primary_hits > 0:
        top_paths, top_paths_err = _run_one(GATEWAY_TOP_PATHS_QUERY)

    errors: list[str] = []
    for name, (_, err) in results.items():
        if err:
            errors.append(f"{name}: {err}")
    if top_paths_err:
        errors.append(f"artex_top_paths: {top_paths_err}")

    unique_msgs = sorted({err for _, err in results.values() if err} | ({top_paths_err} if top_paths_err else set()))
    if len(unique_msgs) == 1 and len(errors) >= len(specs):
        error_summary: str | None = unique_msgs[0]
    elif errors:
        error_summary = "；".join(errors[:3])
    else:
        error_summary = None

    return {
        "label": source_label,
        "uid": uid,
        "ok": len(errors) == 0,
        "complete": len(errors) == 0,
        "error": error_summary,
        "hit_count": primary_hits + fallback_hits,
        "primary_hit_count": primary_hits,
        "fallback_hit_count": fallback_hits,
        "rows": primary_rows,
        "fallback_rows": fallback_rows,
        "top_paths": top_paths,
        "scanner_ua_rows": results["scanner_ua"][0],
        "exploit_path_rows": results["exploit_paths"][0],
        "burst_4xx_rows": results["burst_4xx"][0],
        "pay_notify_rows": results["pay_notify"][0],
        "pay_probe_rows": results["pay_probe"][0],
    }


def collect_scan_data(
    window: ScanWindow,
    *,
    tls_client: TlsAccessClient,
    grafana_client: GrafanaGatewayClient | None,
    grafana_init_error: str | None = None,
) -> dict[str, Any]:
    sources: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=3) as pool:
        tls_fut = pool.submit(_collect_tls_source, tls_client, window)
        gw_futs = {
            source_key: pool.submit(
                _collect_gateway_source,
                grafana_client,
                grafana_init_error,
                source_label,
                uid,
                window,
            )
            for source_key, source_label, uid in ISTIO_GATEWAY_SOURCES
        }
        sources["tls_access"] = tls_fut.result()
        for source_key, fut in gw_futs.items():
            sources[source_key] = fut.result()

    return analyze_scan(window, sources)


# ---------------------------------------------------------------------------
# Analysis: All-service threat aggregation & dedicated pay-service callbacks
# ---------------------------------------------------------------------------
def _analyze_all_service_threats(
    sources: dict[str, dict[str, Any]],
    artex_gw_routes: list[dict[str, Any]],
    artex_app_routes: list[dict[str, Any]],
) -> dict[str, Any]:
    # Learn authority -> canonical service name mapping from rows that carry both
    authority_to_service: dict[str, str] = {"3rdgate.aihuishou.com": "pay-service"}
    access_src = sources.get("tls_access", {})
    for list_key in ("rows", "scanner_ua_rows", "exploit_path_rows", "pay_summary_rows"):
        for row in access_src.get(list_key, []):
            host = _clean_text(row.get("host"), "")
            topic = _clean_text(row.get("topic"), "")
            if host and topic and ".svc.cluster.local" not in host:
                authority_to_service.setdefault(host.lower(), topic)
    for source_key, _, _ in ISTIO_GATEWAY_SOURCES:
        src = sources.get(source_key, {})
        for list_key in ("rows", "scanner_ua_rows", "exploit_path_rows", "burst_4xx_rows", "pay_notify_rows"):
            for row in src.get(list_key, []):
                auth = _clean_text(row.get("authority"), "")
                svc = _service_short_name(parse_upstream_service(str(row.get("upstream_cluster") or "")))
                if auth and svc != "-":
                    authority_to_service.setdefault(auth.lower(), svc)

    buckets: dict[tuple[str, str], dict[str, Any]] = {}

    def _resolve_target(service: str, authority: str) -> str:
        svc_clean = _clean_text(service, "-")
        auth_clean = _clean_text(authority, "-")
        if svc_clean != "-":
            return svc_clean
        if auth_clean != "-":
            return authority_to_service.get(auth_clean.lower(), auth_clean)
        return "unknown"

    def _record(
        *,
        actor_type: str,
        target: str,
        authority: str,
        layer: str,
        cluster: str,
        category: str,
        severity: str,
        hits: int,
        no_waf: int = 0,
        http_code: str = "-",
        method: str = "-",
        path: str = "-",
        source_ip: str = "-",
        uniq_ip_hint: int = 0,
        user_agent: str = "-",
        first_at: str = "-",
        last_at: str = "-",
        sample_ref: str = "-",
        uniq_paths_hint: int = 0,
    ) -> None:
        if hits <= 0:
            return
        bucket = buckets.setdefault(
            (actor_type, target),
            {
                "actor_type": actor_type,
                "service": target,
                "authorities": Counter(),
                "clusters": set(),
                "categories": Counter(),
                "severity": "low",
                "gw_hits": 0,
                "app_hits": 0,
                "http_200_hits": 0,
                "no_waf_hits": 0,
                "source_ips": Counter(),
                "uniq_ip_estimate": 0,
                "user_agents": Counter(),
                "http_codes": Counter(),
                "top_paths": Counter(),
                "max_burst_paths": 0,
                "first_at": None,
                "last_at": None,
                "samples": [],
            },
        )
        if authority and authority != "-":
            bucket["authorities"][authority] += hits
        bucket["clusters"].add(cluster)
        bucket["categories"][category] += hits
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(bucket["severity"], 0):
            bucket["severity"] = severity
        if layer == "gateway":
            bucket["gw_hits"] += hits
            bucket["no_waf_hits"] += no_waf
        else:
            bucket["app_hits"] += hits
        if http_code == "200":
            bucket["http_200_hits"] += hits
        if http_code != "-":
            bucket["http_codes"][http_code] += hits
        if source_ip and source_ip != "-":
            bucket["source_ips"][source_ip] += hits
        if uniq_ip_hint > bucket["uniq_ip_estimate"]:
            bucket["uniq_ip_estimate"] = uniq_ip_hint
        if uniq_paths_hint > bucket["max_burst_paths"]:
            bucket["max_burst_paths"] = uniq_paths_hint
        if user_agent and user_agent != "-":
            bucket["user_agents"][user_agent] += hits
        if path and path != "-":
            bucket["top_paths"][(method, path.split("?", 1)[0], http_code)] += hits
        if first_at != "-" and (bucket["first_at"] is None or first_at < bucket["first_at"]):
            bucket["first_at"] = first_at
        if last_at != "-" and (bucket["last_at"] is None or last_at > bucket["last_at"]):
            bucket["last_at"] = last_at

        sample = {
            "severity": severity,
            "category": category,
            "cluster": cluster,
            "authority": authority,
            "time": last_at if last_at != "-" else first_at,
            "method": method,
            "path": path,
            "http_code": http_code,
            "source_ip": source_ip,
            "user_agent": user_agent,
            "ref_id": sample_ref,
            "hits": hits,
            "waf_bypassed": layer == "gateway" and no_waf > 0,
        }
        sig = (category, method, path, http_code, source_ip)
        existing_sigs = {
            (s["category"], s["method"], s["path"], s["http_code"], s["source_ip"]) for s in bucket["samples"]
        }
        if sig not in existing_sigs:
            bucket["samples"].append(sample)
            bucket["samples"].sort(
                key=lambda s: (SEVERITY_RANK.get(s["severity"], 0), s["http_code"] == "200", s["hits"]),
                reverse=True,
            )
            if len(bucket["samples"]) > 4:
                bucket["samples"] = bucket["samples"][:4]

    # Fold ARTEX hits into the unified all-service view as well
    for route in artex_gw_routes:
        target = _resolve_target(_service_short_name(route["upstream_service"]), route["authority"])
        sample = route["samples"][0] if route["samples"] else {}
        _record(
            actor_type="external",
            target=target,
            authority=route["authority"],
            layer="gateway",
            cluster=route["cluster"],
            category="ARTEX 渗透",
            severity="critical",
            hits=route["hit_count"],
            no_waf=route["no_waf_count"],
            http_code=sample.get("response_code", "-"),
            method=sample.get("method", "-"),
            path=sample.get("path", "-"),
            source_ip=_first_ip(sample.get("source_ip")),
            user_agent=sample.get("user_agent", "ARTEX"),
            first_at=route["first_at"],
            last_at=route["last_at"],
            sample_ref=sample.get("request_id", "-"),
        )
    for route in artex_app_routes:
        sample = route["samples"][0] if route["samples"] else {}
        _record(
            actor_type="external",
            target=route["service"],
            authority=route["host"],
            layer="app",
            cluster="TLS access",
            category="ARTEX 渗透",
            severity="critical",
            hits=route["hit_count"],
            http_code=sample.get("http_code", "-"),
            method=sample.get("method", "-"),
            path=sample.get("path", "-"),
            source_ip=_first_ip(sample.get("source_ip")),
            user_agent=sample.get("user_agent", "ARTEX"),
            first_at=route["first_at"],
            last_at=route["last_at"],
            sample_ref=sample.get("trace_id", "-"),
        )

    # Istio Gateway: scanner UAs, exploit/traversal paths, 4xx multi-path scan bursts
    for source_key, source_label, _uid in ISTIO_GATEWAY_SOURCES:
        src = sources.get(source_key, {})

        for row in src.get("scanner_ua_rows", []):
            cnt = _int(row.get("cnt"))
            if cnt <= 0:
                continue
            ua = _clean_text(row.get("user_agent"))
            if "artex" in ua.lower() or not is_genuine_scanner_ua(ua):
                continue
            auth = _clean_text(row.get("authority"))
            svc = _service_short_name(parse_upstream_service(str(row.get("upstream_cluster") or "")))
            target = _resolve_target(svc, auth)
            actor_type = "internal_test" if _is_internal_security_test(ua) else "external"
            cat, sev = _classify_scanner_ua(ua)
            rc = _clean_text(row.get("response_code"))
            sp = _clean_text(row.get("sample_path"))
            # Upgrade severity if a recon scanner hits /stats/prometheus or actuator with 200
            if rc == "200" and any(k in sp.lower() for k in ("/stats/prometheus", "/actuator/", "/.env", "/.git")):
                sev = "high" if actor_type == "external" else "medium"
            _record(
                actor_type=actor_type,
                target=target,
                authority=auth,
                layer="gateway",
                cluster=source_label,
                category=cat,
                severity=sev,
                hits=cnt,
                no_waf=_int(row.get("no_waf_cnt")),
                http_code=rc,
                method=_clean_text(row.get("sample_method")),
                path=sp,
                source_ip=_first_ip(row.get("client_ip") or row.get("x_forwarded_for")),
                user_agent=ua,
                first_at=_ms_to_cst(row.get("first_ms")),
                last_at=_ms_to_cst(row.get("last_ms")),
                sample_ref=_clean_text(row.get("sample_request_id")),
            )

        for row in src.get("exploit_path_rows", []):
            cnt = _int(row.get("cnt"))
            if cnt <= 0:
                continue
            ua = _clean_text(row.get("sample_ua"))
            auth = _clean_text(row.get("authority"))
            svc = _service_short_name(parse_upstream_service(str(row.get("upstream_cluster") or "")))
            target = _resolve_target(svc, auth)
            actor_type = "internal_test" if _is_internal_security_test(ua) else "external"
            rc = _clean_text(row.get("response_code"))
            sp = _clean_text(row.get("sample_path") or row.get("base_path"))
            cat, sev = classify_exploit_path(sp, http_code=rc)
            if actor_type == "internal_test" and sev == "critical":
                sev = "high"
            _record(
                actor_type=actor_type,
                target=target,
                authority=auth,
                layer="gateway",
                cluster=source_label,
                category=cat,
                severity=sev,
                hits=cnt,
                no_waf=_int(row.get("no_waf_cnt")),
                http_code=rc,
                method=_clean_text(row.get("method")),
                path=sp,
                source_ip=_first_ip(row.get("sample_ip")),
                uniq_ip_hint=_int(row.get("uniq_ip")),
                user_agent=ua,
                first_at=_ms_to_cst(row.get("first_ms")),
                last_at=_ms_to_cst(row.get("last_ms")),
                sample_ref=_clean_text(row.get("sample_request_id")),
            )

        for row in src.get("burst_4xx_rows", []):
            cnt = _int(row.get("cnt"))
            uniq_paths = _int(row.get("uniq_paths"))
            if cnt <= 0:
                continue
            ua = _clean_text(row.get("sample_ua"))
            auth = _clean_text(row.get("authority"))
            svc = _service_short_name(parse_upstream_service(str(row.get("upstream_cluster") or "")))
            target = _resolve_target(svc, auth)
            actor_type = "internal_test" if _is_internal_security_test(ua) else "external"
            sev = "high" if (cnt >= 500 or uniq_paths >= 200) else "medium"
            if actor_type == "internal_test":
                sev = "low"
            _record(
                actor_type=actor_type,
                target=target,
                authority=auth,
                layer="gateway",
                cluster=source_label,
                category="高频 4xx 目录爆破",
                severity=sev,
                hits=cnt,
                no_waf=_int(row.get("no_waf_cnt")),
                http_code=_clean_text(row.get("response_code")),
                method="GET",
                path=_clean_text(row.get("sample_path")),
                source_ip=_first_ip(row.get("client_ip")),
                user_agent=ua,
                first_at=_ms_to_cst(row.get("first_ms")),
                last_at=_ms_to_cst(row.get("last_ms")),
                sample_ref=_clean_text(row.get("sample_request_id")),
                uniq_paths_hint=uniq_paths,
            )

    # TLS access: scanner UAs & exploit/traversal paths across ALL services
    for row in access_src.get("scanner_ua_rows", []):
        cnt = _int(row.get("cnt"))
        if cnt <= 0:
            continue
        ua = _clean_text(row.get("userAgent"))
        if "artex" in ua.lower() or not is_genuine_scanner_ua(ua):
            continue
        topic = _clean_text(row.get("topic"))
        host = _clean_text(row.get("host"))
        target = _resolve_target(topic, host)
        actor_type = "internal_test" if _is_internal_security_test(ua) else "external"
        cat, sev = _classify_scanner_ua(ua)
        _record(
            actor_type=actor_type,
            target=target,
            authority=host,
            layer="app",
            cluster="TLS access",
            category=cat,
            severity=sev,
            hits=cnt,
            http_code=_clean_text(row.get("httpCode")),
            method=_clean_text(row.get("httpMethod")),
            path=_clean_text(row.get("sample_path")),
            source_ip=_first_ip(row.get("client_ip") or row.get("xForwardedFor")),
            user_agent=ua,
            first_at=_clean_text(row.get("first_t")),
            last_at=_clean_text(row.get("last_t")),
            sample_ref=_extract_trace_id(row.get("sample_trace")),
        )

    for row in access_src.get("exploit_path_rows", []):
        cnt = _int(row.get("cnt"))
        if cnt <= 0:
            continue
        ua = _clean_text(row.get("sample_ua"))
        topic = _clean_text(row.get("topic"))
        host = _clean_text(row.get("host"))
        target = _resolve_target(topic, host)
        actor_type = "internal_test" if _is_internal_security_test(ua) else "external"
        code = _clean_text(row.get("httpCode"))
        sp = _clean_text(row.get("sample_path") or row.get("base_path"))
        cat, sev = classify_exploit_path(sp, http_code=code)
        if actor_type == "internal_test" and sev == "critical":
            sev = "high"
        _record(
            actor_type=actor_type,
            target=target,
            authority=host,
            layer="app",
            cluster="TLS access",
            category=cat,
            severity=sev,
            hits=cnt,
            http_code=code,
            method=_clean_text(row.get("httpMethod")),
            path=sp,
            source_ip=_first_ip(row.get("sample_ip")),
            uniq_ip_hint=_int(row.get("uniq_ip")),
            user_agent=ua,
            first_at=_clean_text(row.get("first_t")),
            last_at=_clean_text(row.get("last_t")),
            sample_ref=_extract_trace_id(row.get("sample_trace")),
        )

    def _finalize(actor_filter: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for b in buckets.values():
            if b["actor_type"] != actor_filter:
                continue
            gw_hits = b["gw_hits"]
            app_hits = b["app_hits"]
            no_waf = b["no_waf_hits"]
            if gw_hits == 0:
                waf_status = "仅应用日志观测"
            elif no_waf == gw_hits:
                waf_status = "未过 WAF"
            elif no_waf == 0:
                waf_status = "经过 WAF"
            else:
                waf_status = f"部分未过 WAF ({no_waf}/{gw_hits})"
            top_paths = [
                {"method": m, "path": p, "http_code": c, "hit_count": n}
                for (m, p, c), n in b["top_paths"].most_common(6)
            ]
            items.append(
                {
                    "service": b["service"],
                    "authorities": [a for a, _ in b["authorities"].most_common(5)],
                    "clusters": sorted(b["clusters"]),
                    "severity": b["severity"],
                    "categories": [cat for cat, _ in b["categories"].most_common()],
                    "category_counts": dict(b["categories"].most_common()),
                    "gw_hits": gw_hits,
                    "app_hits": app_hits,
                    "total_hits": gw_hits + app_hits,
                    "http_200_hits": b["http_200_hits"],
                    "no_waf_hits": no_waf,
                    "waf_status": waf_status,
                    "max_burst_paths": b["max_burst_paths"],
                    "uniq_ip_count": max(len(b["source_ips"]), b["uniq_ip_estimate"]),
                    "source_ips": [ip for ip, _ in b["source_ips"].most_common(8)],
                    "user_agents": [ua for ua, _ in b["user_agents"].most_common(5)],
                    "http_codes": dict(b["http_codes"].most_common(6)),
                    "first_at": b["first_at"] or "-",
                    "last_at": b["last_at"] or "-",
                    "top_paths": top_paths,
                    "samples": b["samples"],
                }
            )
        items.sort(
            key=lambda x: (
                SEVERITY_RANK.get(x["severity"], 0),
                x["http_200_hits"] > 0,
                x["total_hits"],
            ),
            reverse=True,
        )
        return items

    external_services = _finalize("external")
    internal_services = _finalize("internal_test")
    category_totals: Counter[str] = Counter()
    for item in external_services:
        for cat, cnt in item["category_counts"].items():
            category_totals[cat] += cnt

    return {
        "external_service_count": len(external_services),
        "external_gw_hits": sum(x["gw_hits"] for x in external_services),
        "external_app_hits": sum(x["app_hits"] for x in external_services),
        "external_total_hits": sum(x["total_hits"] for x in external_services),
        "external_critical_services": [x["service"] for x in external_services if x["severity"] == "critical"],
        "external_category_totals": dict(category_totals.most_common()),
        "external_services": external_services,
        "internal_test_service_count": len(internal_services),
        "internal_test_gw_hits": sum(x["gw_hits"] for x in internal_services),
        "internal_test_app_hits": sum(x["app_hits"] for x in internal_services),
        "internal_test_total_hits": sum(x["total_hits"] for x in internal_services),
        "internal_test_services": internal_services,
    }


def _classify_pay_anomaly(
    *,
    path: str,
    method: str,
    http_code: str,
    business_code: str,
    user_agent: str,
    source_layer: str,
    is_notify_route: bool,
) -> tuple[str, str]:
    """Return (anomaly_type, severity) for a pay-service callback anomaly."""
    p = _clean_text(path, "").lower()
    m = _clean_text(method, "").upper()
    ua_l = _clean_text(user_agent, "").lower()
    is_200 = _clean_text(http_code, "") == "200"

    if any(tok in p for tok in ("..", "%2e", "%252e", "%252f")):
        return "path_traversal", "critical"
    if not is_notify_route:
        return "gateway_probe", "medium" if not _is_internal_security_test(ua_l) else "low"
    if any(tok in p for tok in ("quickpay", "/bank/refund", "testmch")):
        return "deprecated_or_fuzz", "high"
    if m == "POST":
        if any(
            tok in ua_l
            for tok in (
                "artex",
                "gobuster",
                "nmap",
                "sqlmap",
                "nikto",
                "nuclei",
                "curl",
                "python",
                "postman",
                "apifox",
                "chrome/",
                "firefox/",
                "ahs-security-test",
            )
        ):
            return "forged_post", "critical" if is_200 else "high"
        # Normal server-to-server SDK POST returning 4xx/5xx or business error code
        return "callback_error", "medium"
    # Non-POST (GET/PUT/HEAD/etc.) on POST-only callback endpoints
    return "non_post_probe", "high"


def _analyze_pay_service_callbacks(sources: dict[str, dict[str, Any]]) -> dict[str, Any]:
    access_src = sources.get("tls_access", {})

    # 1. Channel & endpoint traffic statistics (from TLS access external pay-service logs)
    channels_map: dict[str, dict[str, Any]] = {}
    endpoints_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    total_callbacks = 0
    total_2xx = 0
    total_4xx_5xx = 0

    for row in access_src.get("pay_summary_rows", []):
        cnt = _int(row.get("cnt"))
        if cnt <= 0:
            continue
        host = _clean_text(row.get("host"))
        method = _clean_text(row.get("httpMethod"))
        base_path = _clean_text(row.get("base_path"))
        code = _clean_text(row.get("httpCode"))
        if _is_internal_pay_rpc(host, "", base_path, method, code, client_ip="-" if _int(row.get("uniq_ip")) == 0 or host.lower() != "3rdgate.aihuishou.com" else "ext"):
            continue
        ch_key, ch_label = classify_pay_callback_channel(base_path)
        total_callbacks += cnt
        code_num = _int(code, 0)
        if 200 <= code_num < 400:
            total_2xx += cnt
        elif code_num >= 400:
            total_4xx_5xx += cnt

        ch = channels_map.setdefault(
            ch_key,
            {
                "channel": ch_key,
                "label": ch_label,
                "hit_count": 0,
                "uniq_ip_max": 0,
                "http_codes": Counter(),
                "methods": Counter(),
                "endpoints": Counter(),
                "first_at": None,
                "last_at": None,
            },
        )
        ch["hit_count"] += cnt
        ch["uniq_ip_max"] = max(ch["uniq_ip_max"], _int(row.get("uniq_ip")))
        ch["http_codes"][code] += cnt
        ch["methods"][method] += cnt
        ch["endpoints"][base_path] += cnt
        ft, lt = _clean_text(row.get("first_t")), _clean_text(row.get("last_t"))
        if ft != "-" and (ch["first_at"] is None or ft < ch["first_at"]):
            ch["first_at"] = ft
        if lt != "-" and (ch["last_at"] is None or lt > ch["last_at"]):
            ch["last_at"] = lt

        ep = endpoints_map.setdefault(
            (ch_label, method, base_path),
            {
                "channel": ch_label,
                "host": host,
                "method": method,
                "path": base_path,
                "hit_count": 0,
                "uniq_ip": 0,
                "http_codes": Counter(),
                "sample_ua": _clean_text(row.get("sample_ua")),
            },
        )
        ep["hit_count"] += cnt
        ep["uniq_ip"] = max(ep["uniq_ip"], _int(row.get("uniq_ip")))
        ep["http_codes"][code] += cnt

    channels = [
        {
            "channel": ch["channel"],
            "label": ch["label"],
            "hit_count": ch["hit_count"],
            "uniq_ip_max": ch["uniq_ip_max"],
            "http_codes": dict(ch["http_codes"].most_common()),
            "methods": dict(ch["methods"].most_common()),
            "top_endpoints": [{"path": p, "hit_count": n} for p, n in ch["endpoints"].most_common(4)],
            "first_at": ch["first_at"] or "-",
            "last_at": ch["last_at"] or "-",
        }
        for ch in sorted(channels_map.values(), key=lambda x: x["hit_count"], reverse=True)
    ]
    top_endpoints = [
        {
            "channel": ep["channel"],
            "host": ep["host"],
            "method": ep["method"],
            "path": ep["path"],
            "hit_count": ep["hit_count"],
            "uniq_ip": ep["uniq_ip"],
            "http_codes": dict(ep["http_codes"].most_common()),
            "sample_ua": ep["sample_ua"],
        }
        for ep in sorted(endpoints_map.values(), key=lambda x: x["hit_count"], reverse=True)[:25]
    ]

    # 2. Anomalies & attacks across BOTH gateway (/pay-service-notify/ + /pay-service/*) and TLS access
    attack_events: list[dict[str, Any]] = []
    callback_errors: list[dict[str, Any]] = []
    seen_gw_norm_keys: set[tuple[str, str, str]] = set()

    for source_key, source_label, _uid in ISTIO_GATEWAY_SOURCES:
        src = sources.get(source_key, {})

        # 2a. Gateway /pay-service-notify/ route anomalies
        for row in src.get("pay_notify_rows", []):
            cnt = _int(row.get("cnt"))
            if cnt <= 0:
                continue
            method = _clean_text(row.get("method"))
            path = _clean_text(row.get("path"))
            rc = _clean_text(row.get("response_code"))
            sc = _clean_text(row.get("status_code"))
            ua = _clean_text(row.get("user_agent"))
            ip = _first_ip(row.get("client_ip") or row.get("x_forwarded_for"))
            auth = _clean_text(row.get("authority"))
            route_name = _clean_text(row.get("route_name"))
            no_waf = _int(row.get("no_waf_cnt"))

            if _is_legit_pay_browser_redirect(path, method, rc, sc):
                continue

            atype, sev = _classify_pay_anomaly(
                path=path,
                method=method,
                http_code=rc,
                business_code=sc,
                user_agent=ua,
                source_layer="gateway",
                is_notify_route=True,
            )
            norm_path = _normalize_pay_callback_path(path)
            seen_gw_norm_keys.add((method.upper(), norm_path.lower(), ip))
            event = {
                "anomaly_type": atype,
                "anomaly_label": PAY_ANOMALY_LABELS[atype],
                "severity": sev,
                "actor_type": "internal_test" if _is_internal_security_test(ua) else "external",
                "source": source_label,
                "layer": "gateway",
                "authority": auth,
                "route_name": route_name,
                "method": method,
                "path": path,
                "normalized_path": norm_path,
                "http_code": rc,
                "business_code": sc,
                "hit_count": cnt,
                "no_waf_count": no_waf,
                "waf_status": "未过 WAF" if no_waf == cnt else ("经过 WAF" if no_waf == 0 else f"部分未过 WAF ({no_waf}/{cnt})"),
                "source_ip": ip,
                "user_agent": ua,
                "first_at": _ms_to_cst(row.get("first_ms")),
                "last_at": _ms_to_cst(row.get("last_ms")),
                "ref_id": _clean_text(row.get("sample_request_id")),
            }
            if atype == "callback_error":
                callback_errors.append(event)
            else:
                attack_events.append(event)

        # 2b. Gateway non-notify /pay-service/* probes across ALL authorities
        for row in src.get("pay_probe_rows", []):
            cnt = _int(row.get("cnt"))
            if cnt <= 0:
                continue
            auth = _clean_text(row.get("authority"))
            app = _clean_text(row.get("app"))
            method = _clean_text(row.get("method"))
            path = _clean_text(row.get("sample_path") or row.get("base_path"))
            rc = _clean_text(row.get("response_code"))
            sc = _clean_text(row.get("status_code"))
            ua = _clean_text(row.get("user_agent"))
            ip = _first_ip(row.get("client_ip") or row.get("x_forwarded_for"))
            if _is_internal_pay_rpc(auth, app, path, method, rc, client_ip=ip):
                continue
            if path.lower().startswith("/pay-service-notify/"):
                continue  # Already covered in pay_notify_rows
            no_waf = _int(row.get("no_waf_cnt"))
            atype, sev = _classify_pay_anomaly(
                path=path,
                method=method,
                http_code=rc,
                business_code=sc,
                user_agent=ua,
                source_layer="gateway",
                is_notify_route=False,
            )
            attack_events.append(
                {
                    "anomaly_type": atype,
                    "anomaly_label": PAY_ANOMALY_LABELS[atype],
                    "severity": sev,
                    "actor_type": "internal_test" if _is_internal_security_test(ua) else "external",
                    "source": source_label,
                    "layer": "gateway",
                    "authority": auth,
                    "route_name": _clean_text(row.get("route_name")),
                    "method": method,
                    "path": path,
                    "normalized_path": path.split("?", 1)[0],
                    "http_code": rc,
                    "business_code": sc,
                    "hit_count": cnt,
                    "no_waf_count": no_waf,
                    "waf_status": "未过 WAF" if no_waf == cnt else ("经过 WAF" if no_waf == 0 else f"部分未过 WAF ({no_waf}/{cnt})"),
                    "source_ip": ip,
                    "user_agent": ua,
                    "first_at": _ms_to_cst(row.get("first_ms")),
                    "last_at": _ms_to_cst(row.get("last_ms")),
                    "ref_id": _clean_text(row.get("sample_request_id")),
                }
            )

    # 2c. TLS access pay-service external anomalies (critical: proves penetration reached pay-service!)
    for row in access_src.get("pay_anomaly_rows", []):
        cnt = _int(row.get("cnt"))
        if cnt <= 0:
            continue
        host = _clean_text(row.get("host"))
        method = _clean_text(row.get("httpMethod"))
        path = _clean_text(row.get("path"))
        http_code = _clean_text(row.get("httpCode"))
        resp_code = _clean_text(row.get("responseCode"))
        ua = _clean_text(row.get("userAgent"))
        ip = _first_ip(row.get("client_ip") or row.get("xForwardedFor"))

        if _is_internal_pay_rpc(host, "", path, method, http_code, client_ip=ip):
            continue
        if _is_legit_pay_browser_redirect(path, method, http_code, resp_code):
            continue

        is_notify = path.lower().startswith("/pay-service/notification/")
        atype, sev = _classify_pay_anomaly(
            path=path,
            method=method,
            http_code=http_code,
            business_code=resp_code,
            user_agent=ua,
            source_layer="app",
            is_notify_route=is_notify,
        )
        norm_path = path.split("?", 1)[0]
        # Keep TLS access path_traversal / forged_post even when seen on GW (proves app-layer 200 reach!),
        # and deduplicate routine GET 405 probes already captured at GW with same (method, norm_path, ip).
        if atype in {"non_post_probe", "deprecated_or_fuzz"} and (method.upper(), norm_path.lower(), ip) in seen_gw_norm_keys:
            continue

        event = {
            "anomaly_type": atype,
            "anomaly_label": PAY_ANOMALY_LABELS[atype],
            "severity": sev,
            "actor_type": "internal_test" if _is_internal_security_test(ua) else "external",
            "source": "TLS access (pay-service)",
            "layer": "app",
            "authority": host,
            "route_name": "pay-service",
            "method": method,
            "path": path,
            "normalized_path": norm_path,
            "http_code": http_code,
            "business_code": resp_code,
            "hit_count": cnt,
            "no_waf_count": 0,
            "waf_status": "已穿透至应用层",
            "source_ip": ip,
            "user_agent": ua,
            "first_at": _clean_text(row.get("first_t")),
            "last_at": _clean_text(row.get("last_t")),
            "ref_id": _extract_trace_id(row.get("sample_trace")),
        }
        if atype == "callback_error":
            callback_errors.append(event)
        else:
            attack_events.append(event)

    attack_events.sort(
        key=lambda e: (
            PAY_ANOMALY_RANK.get(e["anomaly_type"], 0),
            SEVERITY_RANK.get(e["severity"], 0),
            e["layer"] == "app",
            e["http_code"] == "200",
            e["hit_count"],
        ),
        reverse=True,
    )
    callback_errors.sort(key=lambda e: e["hit_count"], reverse=True)

    # Aggregate attack summary groups by (anomaly_type, actor_type) for crisp Feishu display
    attack_groups_map: dict[tuple[str, str], dict[str, Any]] = {}
    for ev in attack_events:
        gkey = (ev["anomaly_type"], ev["actor_type"])
        grp = attack_groups_map.setdefault(
            gkey,
            {
                "anomaly_type": ev["anomaly_type"],
                "anomaly_label": ev["anomaly_label"],
                "actor_type": ev["actor_type"],
                "severity": ev["severity"],
                "hit_count": 0,
                "ips": Counter(),
                "paths": Counter(),
                "authorities": Counter(),
                "user_agents": Counter(),
                "layers": set(),
                "samples": [],
            },
        )
        grp["hit_count"] += ev["hit_count"]
        if SEVERITY_RANK.get(ev["severity"], 0) > SEVERITY_RANK.get(grp["severity"], 0):
            grp["severity"] = ev["severity"]
        if ev["source_ip"] != "-":
            grp["ips"][ev["source_ip"]] += ev["hit_count"]
        grp["paths"][f"{ev['method']} {ev['path'].split('?', 1)[0]}"] += ev["hit_count"]
        grp["authorities"][ev["authority"]] += ev["hit_count"]
        if ev["user_agent"] != "-":
            grp["user_agents"][ev["user_agent"]] += ev["hit_count"]
        grp["layers"].add(ev["layer"])
        if len(grp["samples"]) < 4:
            grp["samples"].append(ev)

    attack_groups = [
        {
            "anomaly_type": g["anomaly_type"],
            "anomaly_label": g["anomaly_label"],
            "actor_type": g["actor_type"],
            "severity": g["severity"],
            "hit_count": g["hit_count"],
            "uniq_ip_count": len(g["ips"]),
            "source_ips": [ip for ip, _ in g["ips"].most_common(8)],
            "uniq_path_count": len(g["paths"]),
            "top_paths": [{"path": p, "hit_count": n} for p, n in g["paths"].most_common(6)],
            "authorities": [a for a, _ in g["authorities"].most_common(4)],
            "user_agents": [ua for ua, _ in g["user_agents"].most_common(4)],
            "layers": sorted(g["layers"]),
            "samples": g["samples"],
        }
        for g in sorted(
            attack_groups_map.values(),
            key=lambda x: (
                x["actor_type"] == "external",
                PAY_ANOMALY_RANK.get(x["anomaly_type"], 0),
                x["hit_count"],
            ),
            reverse=True,
        )
    ]

    # Aggregate callback business errors by (path, http_code, business_code)
    err_group_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    for ev in callback_errors:
        ekey = (ev["path"].split("?", 1)[0], ev["http_code"], ev["business_code"])
        eg = err_group_map.setdefault(
            ekey,
            {
                "path": ekey[0],
                "http_code": ekey[1],
                "business_code": ekey[2],
                "hit_count": 0,
                "ips": Counter(),
                "user_agent": ev["user_agent"],
                "first_at": ev["first_at"],
                "last_at": ev["last_at"],
            },
        )
        eg["hit_count"] += ev["hit_count"]
        if ev["source_ip"] != "-":
            eg["ips"][ev["source_ip"]] += ev["hit_count"]
        if ev["first_at"] != "-" and (eg["first_at"] == "-" or ev["first_at"] < eg["first_at"]):
            eg["first_at"] = ev["first_at"]
        if ev["last_at"] != "-" and (eg["last_at"] == "-" or ev["last_at"] > eg["last_at"]):
            eg["last_at"] = ev["last_at"]

    callback_error_summary = [
        {
            "path": eg["path"],
            "http_code": eg["http_code"],
            "business_code": eg["business_code"],
            "hit_count": eg["hit_count"],
            "source_ips": [ip for ip, _ in eg["ips"].most_common(6)],
            "user_agent": eg["user_agent"],
            "first_at": eg["first_at"],
            "last_at": eg["last_at"],
        }
        for eg in sorted(err_group_map.values(), key=lambda x: x["hit_count"], reverse=True)
    ]

    external_attack_events = [e for e in attack_events if e["actor_type"] == "external"]
    internal_probe_events = [e for e in attack_events if e["actor_type"] == "internal_test"]
    traversal_events = [e for e in external_attack_events if e["anomaly_type"] == "path_traversal"]

    return {
        "entrypoint": "3rdgate.aihuishou.com (third-gateway 路由 pay-service-1174: /pay-service-notify/ → pay-service /pay-service/notification/)",
        "total_callbacks": total_callbacks,
        "total_2xx_3xx": total_2xx,
        "total_4xx_5xx": total_4xx_5xx,
        "channel_count": len(channels),
        "external_attack_hits": sum(e["hit_count"] for e in external_attack_events),
        "external_attack_event_count": len(external_attack_events),
        "external_attack_uniq_ips": len({e["source_ip"] for e in external_attack_events if e["source_ip"] != "-"}),
        "path_traversal_hits": sum(e["hit_count"] for e in traversal_events),
        "internal_probe_hits": sum(e["hit_count"] for e in internal_probe_events),
        "callback_error_hits": sum(e["hit_count"] for e in callback_errors),
        "channels": channels,
        "top_endpoints": top_endpoints,
        "attack_groups": attack_groups,
        "attack_events": attack_events,
        "callback_error_summary": callback_error_summary,
    }


def analyze_scan(window: ScanWindow, sources: dict[str, dict[str, Any]]) -> dict[str, Any]:
    gateway_route_map: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    gateway_total = 0

    for source_key, source_label, _uid in ISTIO_GATEWAY_SOURCES:
        src = sources.get(source_key, {})
        if not src.get("rows") and not src.get("fallback_rows"):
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

    # TLS access app-layer routes for ARTEX
    access_src = sources.get("tls_access", {})
    app_entry_map: dict[tuple[str, str], dict[str, Any]] = {}
    downstream_map: dict[tuple[str, str], dict[str, Any]] = {}
    access_total = 0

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

    # New: All-service threat summary & dedicated pay-service payment callback analysis
    all_service_threats = _analyze_all_service_threats(sources, gateway_routes, app_entry_routes)
    pay_service_callbacks = _analyze_pay_service_callbacks(sources)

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

    artex_hits = gateway_total + access_total
    has_external_threats = (
        artex_hits > 0
        or all_service_threats["external_total_hits"] > 0
        or pay_service_callbacks["external_attack_hits"] > 0
    )
    has_internal_tests = (
        all_service_threats["internal_test_total_hits"] > 0
        or pay_service_callbacks["internal_probe_hits"] > 0
    )

    if has_external_threats:
        status = "detected"
        alert_level = "external_attack"
    elif has_internal_tests:
        status = "detected"
        alert_level = "internal_test_only"
    elif failed_sources or incomplete_sources:
        status = "degraded"
        alert_level = "degraded"
    else:
        status = "clean"
        alert_level = "clean"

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
        "schema": "security_scan_v2",
        "report_date": window.report_date,
        "slot_key": window.effective_slot_key,
        "generated_at": datetime.now(TIMEZONE).isoformat(timespec="seconds"),
        "window": {
            "mode": window.mode,
            "start": window.start.isoformat(),
            "end": window.end.isoformat(),
            "start_ms": window.start_ms,
            "end_ms": window.end_ms,
            "label": window.label,
            "display_tag": window.display_tag,
            "span_label": window.span_label,
            "truncated_to_now": window.truncated_to_now,
        },
        "status": status,
        "alert_level": alert_level,
        "partial": bool(failed_sources or incomplete_sources),
        "totals": {
            "gateway_hits": gateway_total,
            "tls_access_hits": access_total,
            "artex_total_hits": artex_hits,
            "gateway_route_count": len(gateway_routes),
            "app_entry_count": len(app_entry_routes),
            "downstream_service_count": len(downstream_services),
            "source_ips": [ip for ip, _ in all_ips.most_common()],
            "user_agents": [ua for ua, _ in all_uas.most_common()],
            "external_threat_services": all_service_threats["external_service_count"],
            "external_threat_hits": all_service_threats["external_total_hits"],
            "internal_test_services": all_service_threats["internal_test_service_count"],
            "internal_test_hits": all_service_threats["internal_test_total_hits"],
            "pay_callback_total": pay_service_callbacks["total_callbacks"],
            "pay_callback_attack_hits": pay_service_callbacks["external_attack_hits"],
            "pay_callback_traversal_hits": pay_service_callbacks["path_traversal_hits"],
            "pay_callback_error_hits": pay_service_callbacks["callback_error_hits"],
        },
        "sources": source_summary,
        "failed_sources": failed_sources,
        "incomplete_sources": incomplete_sources,
        "gateway_routes": gateway_routes,
        "app_entry_routes": app_entry_routes,
        "downstream_services": downstream_services,
        "all_service_threats": all_service_threats,
        "pay_service_callbacks": pay_service_callbacks,
    }


def _format_code_counts(codes: dict[str, int]) -> str:
    if not codes:
        return "-"
    return ", ".join(f"{code}×{cnt}" for code, cnt in codes.items())


def _append_pay_callback_feishu_section(lines: list[str], pay: dict[str, Any], *, span_label: str = "本窗口") -> None:
    lines.append("")
    lines.append("**三、`pay-service` 支付回调专项统计（单独列出）**")
    lines.append(f"- **回调入口**：`{_escape_md_inline(pay['entrypoint'])}`")
    traversal_note = (
        f"（含 **🔴 路径穿越 {pay['path_traversal_hits']} 次**）" if pay["path_traversal_hits"] > 0 else ""
    )
    err_note = f" | 渠道业务报错 **{pay['callback_error_hits']}** 次" if pay["callback_error_hits"] > 0 else ""
    internal_note = f" | 内部测试探测 **{pay['internal_probe_hits']}** 次" if pay["internal_probe_hits"] > 0 else ""
    lines.append(
        f"- **{span_label}概览**：总回调 **{pay['total_callbacks']}** 次（{pay['channel_count']} 个渠道，2xx/3xx **{pay['total_2xx_3xx']}** / 4xx-5xx **{pay['total_4xx_5xx']}**）"
        f" | 外部攻击/探测 **{pay['external_attack_hits']}** 次{traversal_note}（{pay['external_attack_uniq_ips']} 个独立 IP）{err_note}{internal_note}"
    )

    if pay["attack_groups"]:
        lines.append("- **异常与攻击明细**：")
        for idx, grp in enumerate(pay["attack_groups"][:6], start=1):
            badge = SEVERITY_BADGE.get(grp["severity"], "🟡")
            actor_tag = "【内部安全测试】" if grp["actor_type"] == "internal_test" else ""
            ips_bit = "、".join(f"`{_escape_md_inline(ip)}`" for ip in grp["source_ips"][:4]) or "-"
            if grp["uniq_ip_count"] > 4:
                ips_bit += f" 等共 {grp['uniq_ip_count']} 个 IP"
            lines.append(
                f"  {idx}. {badge} {actor_tag}**{grp['anomaly_label']}**：**{grp['hit_count']}** 次"
                f"（涉及 {grp['uniq_path_count']} 个路径 | IP：{ips_bit}）"
            )
            sample_limit = 3 if grp["anomaly_type"] in {"path_traversal", "forged_post"} else 2
            for s in grp["samples"][:sample_limit]:
                code_bit = f"HTTP={s['http_code']}" + (
                    f"/业务码={s['business_code']}" if s["business_code"] not in {"-", ""} else ""
                )
                ref_label = "trace" if s["layer"] == "app" else "reqId"
                ev_time = s["last_at"] if s.get("last_at", "-") != "-" else s.get("first_at", "-")
                lines.append(
                    f"     - [{ev_time}] `{_escape_md_inline(s['authority'])}` `{s['method']} {_escape_md_inline(_truncate_path(s['path'], 85))}` | "
                    f"{code_bit} | {s['waf_status']} | IP=`{_escape_md_inline(s['source_ip'])}` | "
                    f"UA=`{_escape_md_inline(_truncate_path(s['user_agent'], 42))}` | {ref_label}=`{_escape_md_inline(s['ref_id'])}`"
                )
    else:
        lines.append("- **异常与攻击**：无（未发现路径穿越、伪造回调或非 POST 探测）。")

    if pay["callback_error_summary"]:
        err_bits = [
            f"`{_escape_md_inline(_truncate_path(e['path'], 58))}` ({e['http_code']}/{e['business_code']} ×{e['hit_count']})"
            for e in pay["callback_error_summary"][:4]
        ]
        lines.append(f"- **渠道回调业务报错**：{'；'.join(err_bits)}")

    if pay["channels"]:
        lines.append("- **各支付渠道回调量统计**：")
        for ch in pay["channels"][:10]:
            top_ep = ch["top_endpoints"][0] if ch["top_endpoints"] else None
            ep_bit = (
                f" | Top: `{_escape_md_inline(_truncate_path(top_ep['path'], 55))}` ({top_ep['hit_count']})"
                if top_ep
                else ""
            )
            lines.append(
                f"  - **{ch['label']}**：**{ch['hit_count']}** 次（最大独立 IP {ch['uniq_ip_max']}，"
                f"HTTP {_format_code_counts(ch['http_codes'])}）{ep_bit}"
            )
    else:
        lines.append("- **各支付渠道回调量统计**：窗口内无外部支付回调记录。")


def render_feishu_markdown(report: dict[str, Any], *, archive_path: Path | None = None) -> str:
    status = report["status"]
    alert_level = report.get("alert_level", status)
    window_info = report["window"]
    display_tag = window_info.get("display_tag") or report["report_date"]
    span_label = window_info.get("span_label") or "本窗口"
    window_label = window_info["label"]
    totals = report["totals"]
    sources = report["sources"]
    threats = report.get("all_service_threats", {})
    pay = report.get("pay_service_callbacks", {})

    if alert_level == "external_attack":
        header = f"🚨 **【生产安全扫描与攻击巡检】发现疑似攻击/扫描（{display_tag}）**"
    elif alert_level == "internal_test_only":
        header = f"🛡️ **【生产安全扫描与攻击巡检】仅见内部安全测试（{display_tag}）**"
    elif status == "clean":
        header = f"✅ **【生产安全扫描与攻击巡检】未发现攻击（{display_tag}）**"
    else:
        header = f"⚠️ **【生产安全扫描与攻击巡检】巡检数据源异常（{display_tag}）**"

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
        lines.append(
            f"- **巡检结论**：{span_label}在生产 TLS `access` 及上海/北京 Istio 网关均未发现 ARTEX 或其他扫描/攻击特征（0 命中）。"
        )
        if pay:
            _append_pay_callback_feishu_section(lines, pay, span_label=span_label)
        lines.append("")
        lines.append("**已核验数据源**")
        for src in sources.values():
            lines.append(f"- {src['label']}：正常（0 命中）")
        if archive_path is not None:
            lines.append(f"\n本地归档：`{archive_path}`")
        return "\n".join(lines)

    if status == "degraded":
        lines.append(
            f"- **巡检结论**：部分数据源查询失败或结果不完整，**无法确认{span_label}无 ARTEX 攻击或其他安全扫描**，请检查上述异常后重跑。"
        )
        if pay and (pay.get("total_callbacks") or pay.get("attack_groups")):
            _append_pay_callback_feishu_section(lines, pay, span_label=span_label)
        lines.append("")
        lines.append("**数据源核验状态**")
        for src in sources.values():
            if src["ok"]:
                flag = "正常" if src["complete"] else "结果不完整"
                lines.append(f"- {src['label']}：{flag}（ARTEX {src['hit_count']} 命中）")
            else:
                lines.append(f"- {src['label']}：失败 — {src['error']}")
        if archive_path is not None:
            lines.append(f"\n本地归档：`{archive_path}`")
        return "\n".join(lines)

    # status == "detected"
    lines.append(
        f"- **总览**：ARTEX **{totals['gateway_hits']}** 网关 / **{totals['tls_access_hits']}** 应用 | "
        f"全服务外部扫描攻击 **{threats.get('external_service_count', 0)}** 个服务（网关 {threats.get('external_gw_hits', 0)} / 应用 {threats.get('external_app_hits', 0)}） | "
        f"内部安全测试 **{threats.get('internal_test_service_count', 0)}** 个服务 | "
        f"`pay-service` 回调外部异常 **{pay.get('external_attack_hits', 0)}** 次"
    )

    # Section 1: ARTEX dedicated
    lines.append("")
    lines.append("**一、ARTEX 专项渗透巡检**")
    if totals["gateway_hits"] > 0 or totals["tls_access_hits"] > 0:
        ips_str = "、".join(f"`{_escape_md_inline(ip)}`" for ip in totals["source_ips"][:6]) or "-"
        uas_str = "、".join(f"`{_escape_md_inline(ua)}`" for ua in totals["user_agents"][:4]) or "-"
        lines.append(f"- **命中**：Istio 网关 **{totals['gateway_hits']}** 次 / TLS `access` **{totals['tls_access_hits']}** 次 | IP：{ips_str} | UA：{uas_str}")
        if report["gateway_routes"]:
            for idx, route in enumerate(report["gateway_routes"][:6], start=1):
                route_ips = "、".join(f"`{_escape_md_inline(ip)}`" for ip in route["source_ips"][:4]) or "-"
                rc_text = _format_code_counts(route["response_codes"])
                sc_text = _format_code_counts(route["status_codes"])
                code_summary = f"网关码 {rc_text}" + (f"（上游码 {sc_text}）" if sc_text != "-" else "")
                lines.append(
                    f"{idx}. **`{_escape_md_inline(route['authority'])}`** → {route['cluster']} `{_escape_md_inline(route['gateway_app'])}` "
                    f"/ 路由 `{_escape_md_inline(route['route_name'])}` → `{_escape_md_inline(route['upstream_service'])}`"
                )
                lines.append(
                    f"   - 命中：**{route['hit_count']}** 次 | WAF：**{route['waf_status']}** | "
                    f"时段：{route['first_at']} ~ {route['last_at']} | IP：{route_ips} | {code_summary}"
                )
                if route["top_paths"]:
                    path_bits = [
                        f"`{p['method']} {_escape_md_inline(_truncate_path(p['path'], 70))}` ({p['hit_count']}次)"
                        for p in route["top_paths"][:2]
                    ]
                    lines.append(f"   - Top 路径：{'；'.join(path_bits)}")
                for sample in route["samples"][:2]:
                    waf_flag = "未过WAF" if sample["waf_bypassed"] else "过WAF"
                    lines.append(
                        f"   - 证据：[{sample['time']}] `{sample['method']} {_escape_md_inline(_truncate_path(sample['path'], 85))}` | "
                        f"码={sample['response_code']}/{sample['status_code']} | IP=`{_escape_md_inline(sample['source_ip'])}` | "
                        f"UA=`{_escape_md_inline(sample['user_agent'])}` | {waf_flag} | reqId=`{_escape_md_inline(sample['request_id'])}`"
                    )
        elif report["app_entry_routes"]:
            for idx, route in enumerate(report["app_entry_routes"][:4], start=1):
                lines.append(
                    f"{idx}. **`{_escape_md_inline(route['host'])}`** → `{_escape_md_inline(route['service'])}`（{route['hit_count']} 次，HTTP {_format_code_counts(route['http_codes'])}）"
                )
        if report["downstream_services"]:
            lines.append("- **穿透波及内部下游服务**：")
            for svc in report["downstream_services"][:4]:
                sample = svc["samples"][0] if svc["samples"] else None
                trace_bit = f" | trace=`{_escape_md_inline(sample['trace_id'])}`" if sample else ""
                lines.append(
                    f"  - `{_escape_md_inline(svc['service'])}`（`{_escape_md_inline(svc['host'])}`）：**{svc['hit_count']}** 次{trace_bit}"
                )
    else:
        lines.append(f"- {span_label}未发现 ARTEX 渗透特征（0 命中）。")

    # Section 2: All-service scan & attack statistics
    lines.append("")
    lines.append("**二、全服务扫描与攻击统计（所有服务）**")
    ext_services = threats.get("external_services", [])
    if ext_services:
        cat_bits = [f"{k} {v}" for k, v in list(threats.get("external_category_totals", {}).items())[:6]]
        lines.append(
            f"- **外部扫描/攻击**：涉及 **{len(ext_services)}** 个服务/域名（类型分布：{' / '.join(cat_bits)}）"
        )
        for idx, item in enumerate(ext_services[:12], start=1):
            badge = SEVERITY_BADGE.get(item["severity"], "🟡")
            auth_bit = (
                f"（`{'`、`'.join(_escape_md_inline(a) for a in item['authorities'][:2])}`）"
                if item["authorities"] and item["authorities"] != [item["service"]]
                else ""
            )
            cats = "、".join(item["categories"][:3])
            hit_parts = []
            if item["gw_hits"]:
                hit_parts.append(f"网关 {item['gw_hits']}")
            if item["app_hits"]:
                hit_parts.append(f"应用 {item['app_hits']}")
            pen_bit = f" | **200穿透 {item['http_200_hits']}**" if item["http_200_hits"] > 0 else ""
            burst_bit = f" | 单IP扫 {item['max_burst_paths']} 路径" if item["max_burst_paths"] >= 20 else ""
            lines.append(
                f"{idx}. {badge} **`{_escape_md_inline(item['service'])}`**{auth_bit} — {cats} | "
                f"{'/'.join(hit_parts)} 次 | {item['waf_status']}{pen_bit}{burst_bit} | 独立 IP≈{item['uniq_ip_count']}"
            )
            if item["samples"]:
                s = item["samples"][0]
                lines.append(
                    f"   - 样本：[{s['time']}] `{s['method']} {_escape_md_inline(_truncate_path(s['path'], 80))}` | "
                    f"HTTP={s['http_code']} | IP=`{_escape_md_inline(s['source_ip'])}` | "
                    f"UA=`{_escape_md_inline(_truncate_path(s['user_agent'], 40))}` | ref=`{_escape_md_inline(s['ref_id'])}`"
                )
        if len(ext_services) > 12:
            rest_names = "、".join(f"`{_escape_md_inline(x['service'])}`" for x in ext_services[12:22])
            lines.append(f"- 其余 {len(ext_services) - 12} 个低/中危服务：{rest_names}（详见本地完整归档）")
    else:
        lines.append("- **外部扫描/攻击**：未发现其他外部扫描或漏洞探测（0 命中）。")

    int_services = threats.get("internal_test_services", [])
    if int_services:
        int_bits = []
        for item in int_services[:8]:
            pen = f",200×{item['http_200_hits']}" if item["http_200_hits"] > 0 else ""
            int_bits.append(f"`{_escape_md_inline(item['service'])}`({item['total_hits']}{pen})")
        more = f" 等共 {len(int_services)} 个服务" if len(int_services) > 8 else ""
        lines.append(
            f"- **内部安全测试（`ahs-security-test`）**：共波及 **{len(int_services)}** 个服务"
            f"（网关 {threats.get('internal_test_gw_hits', 0)} / 应用 {threats.get('internal_test_app_hits', 0)} 次）："
            f"{'、'.join(int_bits)}{more}"
        )

    # Section 3: Dedicated pay-service payment callback report
    if pay:
        _append_pay_callback_feishu_section(lines, pay, span_label=span_label)

    lines.append("")
    lines.append("**数据源核验**")
    for src in sources.values():
        if src["ok"]:
            lines.append(f"- {src['label']}：正常")
        else:
            lines.append(f"- {src['label']}：失败 — {src['error']}")

    if archive_path is not None:
        lines.append(f"\n完整归档（含全部服务明细与原始样本）：`{archive_path}`")

    rendered = "\n".join(lines)
    if len(rendered) > MAX_FEISHU_MARKDOWN_CHARS:
        suffix = "\n\n（消息超出长度上限已截断，完整全服务统计、支付回调明细与证据请查看本地归档文件）"
        rendered = rendered[: MAX_FEISHU_MARKDOWN_CHARS - len(suffix)] + suffix
    return rendered


def render_archive_markdown(report: dict[str, Any]) -> str:
    threats = report.get("all_service_threats", {})
    pay = report.get("pay_service_callbacks", {})
    window_info = report["window"]
    display_tag = window_info.get("display_tag") or report["report_date"]
    span_label = window_info.get("span_label") or "本窗口"
    lines = [
        f"# 生产安全扫描与攻击巡检报告（{display_tag}）",
        "",
        f"- **状态**：`{report['status']}` / `{report.get('alert_level', report['status'])}`"
        + ("（存在数据源异常/不完整）" if report["partial"] else ""),
        f"- **巡检窗口**：{report['window']['label']}",
        f"- **生成时间**：{report['generated_at']}",
        f"- **ARTEX 命中**：网关 {report['totals']['gateway_hits']} / TLS access {report['totals']['tls_access_hits']}",
        f"- **全服务外部扫描/攻击**：{threats.get('external_service_count', 0)} 个服务（网关 {threats.get('external_gw_hits', 0)} / 应用 {threats.get('external_app_hits', 0)}）",
        f"- **内部安全测试**：{threats.get('internal_test_service_count', 0)} 个服务（网关 {threats.get('internal_test_gw_hits', 0)} / 应用 {threats.get('internal_test_app_hits', 0)}）",
        f"- **`pay-service` 支付回调**：总计 {pay.get('total_callbacks', 0)} 次 / 外部攻击异常 {pay.get('external_attack_hits', 0)} 次（路径穿越 {pay.get('path_traversal_hits', 0)} 次）/ 渠道报错 {pay.get('callback_error_hits', 0)} 次",
        "",
        "## 数据源状态",
        "",
        "| 数据源 | 状态 | 完整性 | ARTEX 命中 | 错误 |",
        "| --- | --- | --- | ---: | --- |",
    ]
    for src in report["sources"].values():
        lines.append(
            f"| {src['label']} | {'OK' if src['ok'] else 'FAILED'} | "
            f"{'complete' if src['complete'] else 'incomplete'} | {src['hit_count']} | {src['error'] or '-'} |"
        )

    # Section 1: ARTEX
    lines.extend(["", "## 一、ARTEX 专项渗透巡检", ""])
    if report["gateway_routes"] or report["app_entry_routes"] or report["downstream_services"]:
        for idx, route in enumerate(report["gateway_routes"], start=1):
            lines.extend(
                [
                    f"### 1.{idx} {route['route_display']}",
                    "",
                    f"- **命中数**：{route['hit_count']}（{route['waf_status']}）",
                    f"- **时间窗**：{route['first_at']} ~ {route['last_at']}",
                    f"- **来源 IP**：{', '.join(route['source_ips']) or '-'}",
                    f"- **UA 变体**：{', '.join(route['user_agents']) or '-'}",
                    f"- **网关/上游码**：{_format_code_counts(route['response_codes'])} / {_format_code_counts(route['status_codes'])}",
                    "",
                ]
            )
            for p in route["top_paths"]:
                lines.append(f"- Top 路径：`{p['method']} {p['path']}` ({p['hit_count']} 次)")
            for s in route["samples"]:
                lines.append(
                    f"- 证据 `[{s['time']}]` `{s['method']} {s['path']}` | 码={s['response_code']}/{s['status_code']} | "
                    f"IP=`{s['source_ip']}` | UA=`{s['user_agent']}` | reqId=`{s['request_id']}` | "
                    f"WAF={'绕过' if s['waf_bypassed'] else '经过'}"
                )
            lines.append("")
        for route in report["app_entry_routes"]:
            lines.append(
                f"- 应用入口 `{route['host']}` → `{route['service']}`：**{route['hit_count']}** 次 "
                f"({route['first_at']} ~ {route['last_at']}) | IP={', '.join(route['source_ips']) or '-'} | "
                f"HTTP={_format_code_counts(route['http_codes'])}"
            )
        for svc in report["downstream_services"]:
            lines.append(
                f"- 穿透下游 `{svc['service']}`（`{svc['host']}`）：**{svc['hit_count']}** 次 "
                f"({svc['first_at']} ~ {svc['last_at']}) | HTTP={_format_code_counts(svc['http_codes'])}"
            )
    else:
        lines.append(f"{span_label}未发现 ARTEX 渗透特征（0 命中）。")

    # Section 2: All-service threats
    lines.extend(["", "## 二、全服务扫描与攻击统计（所有服务）", ""])
    ext_services = threats.get("external_services", [])
    if ext_services:
        lines.extend(
            [
                "### 2.1 外部扫描与攻击（按服务汇总）",
                "",
                "| 风险 | 服务/域名 | 关联域名 | 攻击/扫描类型 | 网关命中 | 应用命中 | 200穿透 | WAF状态 | 独立IP |",
                "| --- | --- | --- | --- | ---: | ---: | ---: | --- | ---: |",
            ]
        )
        for item in ext_services:
            lines.append(
                f"| {SEVERITY_BADGE.get(item['severity'], item['severity'])} | `{item['service']}` | "
                f"{', '.join(item['authorities'][:3]) or '-'} | {', '.join(item['categories'])} | "
                f"{item['gw_hits']} | {item['app_hits']} | {item['http_200_hits']} | "
                f"{item['waf_status']} | {item['uniq_ip_count']} |"
            )
        lines.append("")
        for item in ext_services:
            lines.append(f"#### `{item['service']}`（{', '.join(item['categories'])}）")
            lines.append(
                f"- 时段：{item['first_at']} ~ {item['last_at']} | 来源 IP：{', '.join(item['source_ips']) or '-'} | "
                f"HTTP 码：{_format_code_counts(item['http_codes'])}"
            )
            for p in item["top_paths"][:5]:
                lines.append(f"- Top 路径：`{p['method']} {p['path']}` (HTTP {p['http_code']} ×{p['hit_count']})")
            for s in item["samples"]:
                lines.append(
                    f"- 证据 `[{s['time']}]` ({s['cluster']}) `{s['method']} {s['path']}` | HTTP={s['http_code']} | "
                    f"IP=`{s['source_ip']}` | UA=`{s['user_agent']}` | ref=`{s['ref_id']}`"
                )
            lines.append("")
    else:
        lines.append(f"{span_label}未发现外部扫描或攻击。")

    int_services = threats.get("internal_test_services", [])
    if int_services:
        lines.extend(
            [
                "### 2.2 内部安全测试活动（如 `ahs-security-test`）",
                "",
                "| 服务/域名 | 攻击/扫描类型 | 网关命中 | 应用命中 | 200穿透 | WAF状态 | Top 路径 |",
                "| --- | --- | ---: | ---: | ---: | --- | --- |",
            ]
        )
        for item in int_services:
            tp = item["top_paths"][0]["path"] if item["top_paths"] else "-"
            lines.append(
                f"| `{item['service']}` | {', '.join(item['categories'])} | {item['gw_hits']} | "
                f"{item['app_hits']} | {item['http_200_hits']} | {item['waf_status']} | `{_truncate_path(tp, 70)}` |"
            )
        lines.append("")

    # Section 3: Dedicated pay-service payment callback report
    lines.extend(["", "## 三、`pay-service` 支付回调专项统计", ""])
    if pay:
        lines.append(f"- **入口**：`{pay['entrypoint']}`")
        lines.append(
            f"- **总量**：{pay['total_callbacks']} 次（2xx/3xx {pay['total_2xx_3xx']}，4xx/5xx {pay['total_4xx_5xx']}，{pay['channel_count']} 个渠道）"
        )
        lines.append(
            f"- **攻击/探测**：外部 {pay['external_attack_hits']} 次（路径穿越 {pay['path_traversal_hits']} 次，独立 IP {pay['external_attack_uniq_ips']}），内部测试 {pay['internal_probe_hits']} 次"
        )
        lines.append(f"- **渠道业务报错**：{pay['callback_error_hits']} 次")
        lines.append("")

        if pay["attack_events"]:
            lines.extend(
                [
                    "### 3.1 支付回调攻击与异常探测明细",
                    "",
                    "| 风险 | 异常类型 | 归属 | 来源层 | 域名 | 方法与路径 | HTTP/业务码 | 次数 | WAF | 来源 IP | UA | Ref |",
                    "| --- | --- | --- | --- | --- | --- | --- | ---: | --- | --- | --- | --- |",
                ]
            )
            for ev in pay["attack_events"]:
                actor = "内部测试" if ev["actor_type"] == "internal_test" else "外部"
                lines.append(
                    f"| {SEVERITY_BADGE.get(ev['severity'], ev['severity'])} | {ev['anomaly_label']} | {actor} | "
                    f"{ev['source']} | `{ev['authority']}` | `{ev['method']} {ev['path']}` | "
                    f"{ev['http_code']}/{ev['business_code']} | {ev['hit_count']} | {ev['waf_status']} | "
                    f"`{ev['source_ip']}` | `{_truncate_path(ev['user_agent'], 50)}` | `{ev['ref_id']}` |"
                )
            lines.append("")

        if pay["callback_error_summary"]:
            lines.extend(
                [
                    "### 3.2 正常渠道回调业务报错",
                    "",
                    "| 路径 | HTTP/业务码 | 次数 | 来源 IP | 时段 |",
                    "| --- | --- | ---: | --- | --- |",
                ]
            )
            for e in pay["callback_error_summary"]:
                lines.append(
                    f"| `{e['path']}` | {e['http_code']}/{e['business_code']} | {e['hit_count']} | "
                    f"{', '.join(e['source_ips'])} | {e['first_at']} ~ {e['last_at']} |"
                )
            lines.append("")

        if pay["channels"]:
            lines.extend(
                [
                    "### 3.3 各支付渠道回调量统计",
                    "",
                    "| 渠道 | 回调次数 | 最大独立 IP | HTTP 状态码 | Top 回调路径 |",
                    "| --- | ---: | ---: | --- | --- |",
                ]
            )
            for ch in pay["channels"]:
                top_ep = ch["top_endpoints"][0]["path"] if ch["top_endpoints"] else "-"
                lines.append(
                    f"| {ch['label']} | {ch['hit_count']} | {ch['uniq_ip_max']} | "
                    f"{_format_code_counts(ch['http_codes'])} | `{top_ep}` |"
                )
            lines.append("")

        if pay["top_endpoints"]:
            lines.extend(
                [
                    "### 3.4 回调接口路径明细（Top 25）",
                    "",
                    "| 渠道 | 方法 | 路径 | 次数 | 独立 IP | HTTP 状态码 | 代表 UA |",
                    "| --- | --- | --- | ---: | ---: | --- | --- |",
                ]
            )
            for ep in pay["top_endpoints"]:
                lines.append(
                    f"| {ep['channel']} | `{ep['method']}` | `{ep['path']}` | {ep['hit_count']} | "
                    f"{ep['uniq_ip']} | {_format_code_counts(ep['http_codes'])} | `{_truncate_path(ep['sample_ua'], 45)}` |"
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
    slot = report.get("slot_key") or report["report_date"]
    base_name = f"artex-{slot}{suffix}"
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

        slot_key = window.effective_slot_key
        delivery: dict[str, Any] = {
            "report_date": window.report_date,
            "slot_key": slot_key,
            "scan_status": report["status"],
            "alert_level": report.get("alert_level"),
            "archive_md": str(md_path),
            "archive_json": str(json_path),
            "markdown_sha256": hashlib.sha256(feishu_markdown.encode("utf-8")).hexdigest(),
        }

        if no_send or notifier is None:
            delivery["status"] = "skipped_no_send"
            exit_code = 2 if report["partial"] else 0
            return {**delivery, "report": report, "feishu_markdown": feishu_markdown}, exit_code

        use_formal_ledger = window.is_formal_daily and not dry_run
        existing = load_delivery_record(slot_key, delivery_dir=delivery_dir) if use_formal_ledger else None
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
        idem_key = make_idempotency_key(slot_key, feishu_markdown, salt=salt)
        delivery["idempotency_key"] = idem_key
        delivery["recipient_open_id"] = notifier.recipient_open_id
        delivery["formal_schedule"] = use_formal_ledger

        try:
            sent = notifier.send_markdown(feishu_markdown, idempotency_key=idem_key, dry_run=dry_run)
        except DeliveryError as exc:
            delivery["status"] = "delivery_unknown" if exc.uncertain else "failed"
            delivery["error"] = str(exc)
            delivery["attempted_at"] = datetime.now(TIMEZONE).isoformat(timespec="seconds")
            if use_formal_ledger:
                save_delivery_record(slot_key, delivery, delivery_dir=delivery_dir)
            elif not dry_run:
                save_delivery_record(f"{slot_key}-manual", delivery, delivery_dir=delivery_dir)
            return {**delivery, "report": report, "feishu_markdown": feishu_markdown}, 1

        delivery["status"] = "dry_run" if dry_run else "sent"
        delivery["message_id"] = sent.get("message_id")
        delivery["chat_id"] = sent.get("chat_id")
        delivery["sent_at"] = datetime.now(TIMEZONE).isoformat(timespec="seconds")
        if use_formal_ledger:
            save_delivery_record(slot_key, delivery, delivery_dir=delivery_dir)
        elif not dry_run:
            save_delivery_record(f"{slot_key}-manual", delivery, delivery_dir=delivery_dir)

        exit_code = 2 if report["partial"] else 0
        return {**delivery, "report": report, "feishu_markdown": feishu_markdown}, exit_code


def _resolve_binary(explicit: str | None, name: str) -> str:
    if explicit:
        return explicit
    found = shutil.which(name)
    return found or name


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--date", help="按日巡检目标日期 YYYY-MM-DD（扫描前日 12:00 至当日 12:00）")
    parser.add_argument("--hours", type=int, help="滚动扫描最近 N 小时（1~168；默认扫描上一个整点 1 小时窗口）")
    parser.add_argument("--start", help="自定义窗口起点（ISO-8601，需与 --end 同用）")
    parser.add_argument("--end", help="自定义窗口终点（ISO-8601，需与 --start 同用）")
    parser.add_argument("--recipient", default=DEFAULT_RECIPIENT_OPEN_ID, help="飞书接收人 open_id")
    parser.add_argument("--ve", help="ve 可执行文件路径")
    parser.add_argument("--ve-profile", default=DEFAULT_VE_PROFILE, help="ve volclog profile")
    parser.add_argument("--lark-cli", help="lark-cli 可执行文件路径")
    parser.add_argument("--mcp-config", default=str(DEFAULT_MCP_CONFIG), help="Grafana MCP 配置文件路径")
    parser.add_argument("--dry-run", action="store_true", help="真实扫描并执行 lark-cli --dry-run，不实际发送")
    parser.add_argument("--no-send", action="store_true", help="仅扫描和归档，不发送飞书消息")
    parser.add_argument("--force-send", action="store_true", help="忽略当前时段已发送记录，强制重新发送")
    parser.add_argument("--print-message", action="store_true", help="同时将飞书消息正文输出到 stderr")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        window = resolve_window(
            date_str=args.date,
            hours=args.hours,
            start_iso=args.start,
            end_iso=args.end,
        )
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

    totals = outcome.get("report", {}).get("totals", {})
    summary = {
        "report_date": outcome.get("report_date"),
        "slot_key": outcome.get("slot_key"),
        "window": outcome.get("report", {}).get("window", {}).get("label"),
        "scan_status": outcome.get("scan_status"),
        "alert_level": outcome.get("alert_level"),
        "delivery_status": outcome.get("status"),
        "gateway_hits": totals.get("gateway_hits"),
        "tls_access_hits": totals.get("tls_access_hits"),
        "external_threat_services": totals.get("external_threat_services"),
        "external_threat_hits": totals.get("external_threat_hits"),
        "internal_test_services": totals.get("internal_test_services"),
        "pay_callback_total": totals.get("pay_callback_total"),
        "pay_callback_attack_hits": totals.get("pay_callback_attack_hits"),
        "pay_callback_traversal_hits": totals.get("pay_callback_traversal_hits"),
        "message_id": outcome.get("message_id"),
        "archive_md": outcome.get("archive_md"),
        "error": outcome.get("error"),
    }
    print(json.dumps(summary, ensure_ascii=False))
    return code


if __name__ == "__main__":
    raise SystemExit(main())

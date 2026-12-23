import json
from datetime import datetime
from subprocess import CompletedProcess

import httpx
import pytest

from scripts import artex_monitor as am


def _make_grafana_payload(fields, columns, *, status=200, error=None):
    result_a = {
        "status": status,
        "frames": [
            {
                "schema": {"fields": [{"name": name, "type": "string"} for name in fields]},
                "data": {"values": columns},
            }
        ],
    }
    if error:
        result_a["error"] = error
    return {"results": {"A": result_a}}


class FakeTlsClient:
    def __init__(
        self,
        primary_rows=None,
        top_paths=None,
        *,
        scanner_ua_rows=None,
        exploit_path_rows=None,
        pay_summary_rows=None,
        pay_anomaly_rows=None,
        complete=True,
        error=None,
        errors_by_kind=None,
    ):
        self.primary_rows = primary_rows or []
        self.top_paths = top_paths or []
        self.scanner_ua_rows = scanner_ua_rows or []
        self.exploit_path_rows = exploit_path_rows or []
        self.pay_summary_rows = pay_summary_rows or []
        self.pay_anomaly_rows = pay_anomaly_rows or []
        self.complete = complete
        self.error = error
        self.errors_by_kind = errors_by_kind or {}
        self.queries = []

    def _classify(self, sql: str) -> str:
        if sql == am.TLS_ACCESS_TOP_PATHS_QUERY:
            return "top_paths"
        if sql == am.TLS_ACCESS_PRIMARY_QUERY:
            return "primary"
        if sql == am.TLS_ACCESS_SCANNER_UA_QUERY:
            return "scanner_ua"
        if sql == am.TLS_ACCESS_EXPLOIT_PATH_QUERY:
            return "exploit_paths"
        if sql == am.TLS_ACCESS_PAY_CALLBACK_SUMMARY_QUERY:
            return "pay_summary"
        if sql == am.TLS_ACCESS_PAY_CALLBACK_ANOMALY_QUERY:
            return "pay_anomalies"
        return "primary"

    def query(self, sql, window):
        kind = self._classify(sql)
        self.queries.append((kind, sql, window.start_ms, window.end_ms))
        if self.error:
            raise am.ScanError(self.error)
        if kind in self.errors_by_kind:
            raise am.ScanError(self.errors_by_kind[kind])
        mapping = {
            "primary": self.primary_rows,
            "top_paths": self.top_paths,
            "scanner_ua": self.scanner_ua_rows,
            "exploit_paths": self.exploit_path_rows,
            "pay_summary": self.pay_summary_rows,
            "pay_anomalies": self.pay_anomaly_rows,
        }
        return mapping[kind], self.complete


class FakeGrafanaClient:
    def __init__(self, responses=None, errors=None):
        self.responses = responses or {}
        self.errors = errors or {}
        self.queries = []

    def _classify(self, tls_query: str) -> str:
        if tls_query == am.GATEWAY_FALLBACK_QUERY:
            return "fallback"
        if tls_query == am.GATEWAY_TOP_PATHS_QUERY:
            return "top_paths"
        if tls_query == am.GATEWAY_PRIMARY_QUERY:
            return "primary"
        if tls_query == am.GATEWAY_SCANNER_UA_QUERY:
            return "scanner_ua"
        if tls_query == am.GATEWAY_EXPLOIT_PATH_QUERY:
            return "exploit_paths"
        if tls_query == am.GATEWAY_4XX_BURST_QUERY:
            return "burst_4xx"
        if tls_query == am.GATEWAY_PAY_NOTIFY_ANOMALY_QUERY:
            return "pay_notify"
        if tls_query == am.GATEWAY_PAY_PROBE_QUERY:
            return "pay_probe"
        if "split_part(path, '?', 1) IN ('/', '/index.html')" in tls_query:
            return "spa_baseline"
        return "primary"

    def query(self, datasource_uid, tls_query, window):
        kind = self._classify(tls_query)
        self.queries.append((datasource_uid, kind, tls_query, window.start_ms, window.end_ms))
        if datasource_uid in self.errors:
            raise am.ScanError(self.errors[datasource_uid])
        if (datasource_uid, kind) in self.errors:
            raise am.ScanError(self.errors[(datasource_uid, kind)])
        return self.responses.get((datasource_uid, kind), [])


class FakeNotifier:
    def __init__(self, *, recipient="ou_b89c9e16a3f9fb0ebd6509ab701af391", error=None, uncertain=False):
        self.recipient_open_id = recipient
        self.error = error
        self.uncertain = uncertain
        self.calls = []

    def send_card(self, card, *, idempotency_key, dry_run=False):
        self.calls.append({"card": card, "idempotency_key": idempotency_key, "dry_run": dry_run})
        if self.error:
            raise am.DeliveryError(self.error, uncertain=self.uncertain)
        return {
            "ok": True,
            "dry_run": dry_run,
            "identity": "bot",
            "message_id": None if dry_run else f"om_msg_{len(self.calls)}",
            "chat_id": None if dry_run else "oc_p2p_1",
            "create_time": "1797480001",
        }

    def send_markdown(self, markdown, *, idempotency_key, dry_run=False):
        self.calls.append({"markdown": markdown, "idempotency_key": idempotency_key, "dry_run": dry_run})
        if self.error:
            raise am.DeliveryError(self.error, uncertain=self.uncertain)
        return {
            "ok": True,
            "dry_run": dry_run,
            "identity": "bot",
            "message_id": None if dry_run else f"om_msg_{len(self.calls)}",
            "chat_id": None if dry_run else "oc_p2p_1",
            "create_time": "1797480001",
        }


def test_resolve_window_hourly_daily_rolling_and_custom():
    # Default: previous completed 1-hour slot [HH-1:00, HH:00)
    top_now = datetime(2026, 12, 17, 16, 0, 5, tzinfo=am.TIMEZONE)
    win = am.resolve_window(now=top_now)
    assert win.mode == "hourly"
    assert win.report_date == "2026-12-17"
    assert win.effective_slot_key == "2026-12-17-16"
    assert win.start == datetime(2026, 12, 17, 15, 0, 0, tzinfo=am.TIMEZONE)
    assert win.end == datetime(2026, 12, 17, 16, 0, 0, tzinfo=am.TIMEZONE)
    assert win.span_label == "近 1 小时"
    assert win.display_tag == "2026-12-17 15:00~16:00"
    assert win.truncated_to_now is False
    assert win.is_formal_schedule is True

    # Midnight rollover cleanly spans 23:00 ~ 00:00 across dates
    midnight = datetime(2026, 12, 18, 0, 0, 3, tzinfo=am.TIMEZONE)
    mid_win = am.resolve_window(now=midnight)
    assert mid_win.start == datetime(2026, 12, 17, 23, 0, 0, tzinfo=am.TIMEZONE)
    assert mid_win.end == datetime(2026, 12, 18, 0, 0, 0, tzinfo=am.TIMEZONE)
    assert mid_win.effective_slot_key == "2026-12-18-00"

    # Explicit --date preserves daily 24h window with pre-noon truncation
    morning_now = datetime(2026, 12, 17, 10, 15, 0, tzinfo=am.TIMEZONE)
    early_win = am.resolve_window(now=morning_now, date_str="2026-12-17")
    assert early_win.mode == "daily"
    assert early_win.report_date == "2026-12-17"
    assert early_win.start == datetime(2026, 12, 16, 12, 0, 0, tzinfo=am.TIMEZONE)
    assert early_win.end == morning_now
    assert early_win.truncated_to_now is True
    assert early_win.is_formal_daily is False

    # Rolling --hours N
    rolling = am.resolve_window(now=top_now, hours=6)
    assert rolling.mode == "rolling"
    assert rolling.start == datetime(2026, 12, 17, 10, 0, 5, tzinfo=am.TIMEZONE)
    assert rolling.end == top_now
    assert rolling.is_formal_schedule is False

    custom = am.resolve_window(
        start_iso="2026-12-16T12:00:00+08:00",
        end_iso="2026-12-17T09:00:00+08:00",
    )
    assert custom.is_formal_daily is False
    assert custom.report_date == "2026-12-17"


def test_parse_upstream_service_fallback_and_classifiers():
    assert (
        am.parse_upstream_service(
            "outbound|8080|jke-v202612151026277604|gateway-jd.java-service.svc.cluster.local"
        )
        == "gateway-jd (java-service)"
    )
    assert am.parse_upstream_service("") == "-"

    rows = [
        {"user_agent": "Mozilla/5.0 ARTEX", "path": "/api/v1/order", "cnt": "10"},
        {"user_agent": "Mozilla/5.0 Chrome/131", "path": "/bucket/normal-file.jpg", "cnt": "2"},
        {"user_agent": "curl/8.0", "path": "/probe/artex-check", "cnt": "3"},
    ]
    filtered = am.filter_suspicious_fallback_rows(rows)
    assert len(filtered) == 1
    assert filtered[0]["path"] == "/probe/artex-check"

    assert am.classify_exploit_path("/pay-service/notification/%252e%252e%252fdefray/supported-bank-query", http_code="200") == (
        "路径穿越/编码绕过",
        "critical",
    )
    assert am.classify_exploit_path("/golden-gate-service/actuator/env", http_code="200") == (
        "Actuator/监控敏感端点",
        "critical",
    )
    assert am.classify_pay_callback_channel("/pay-service/notification/baofu/app/notify") == ("baofu", "宝付 (baofu)")
    assert am.classify_pay_callback_channel("/pay-service-notify/allin-pay/transfer/notify") == ("allin-pay", "通联 (allin-pay)")
    assert am.classify_pay_callback_channel("/pay-service/notification/%252e%252e%252fdefray/x")[0] == "traversal_escape"

    # Base64 distinctId tokens containing FFuF/w3Af/AWvS must NOT false-positive as scanner UAs
    pjt_ua = (
        "Mozilla/5.0 (Linux; Android 16; V2453A) Chrome/138.0 Mobile Safari/537.36 "
        "appid/pjt407116 distinctId/(bureP+iqc4/FFuFgbKata/w3AfTQNZo/AWvSAkRMCn=)"
    )
    assert am.is_genuine_scanner_ua(pjt_ua) is False
    assert am.is_genuine_scanner_ua("gobuster/3.8.2") is True
    assert am.is_genuine_scanner_ua("Mozilla/5.0 (compatible; CensysInspect/1.1; +https://about.censys.io/)") is True
    assert am.is_genuine_scanner_ua("ahs-security-test-jdaipts-fanxisheng") is True
    assert am.is_genuine_scanner_ua("Hello from Palo Alto Networks, find out more about our scans") is True


def test_detected_report_groups_routes_downstream_and_evidence(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 10, tzinfo=am.TIMEZONE))
    tls = FakeTlsClient(
        primary_rows=[
            {
                "topic": "c2b-gateway-jd",
                "host": "jdgw-src.aihuishou.com",
                "userAgent": "Mozilla/5.0 ARTEX",
                "xForwardedFor": "103.217.190.132",
                "httpMethod": "POST",
                "httpCode": "200",
                "cnt": "499",
                "first_t": "2026-12-16 15:47:17.927",
                "last_t": "2026-12-16 15:50:33.695",
                "sample_path": "/gateway-jd/internal/privacy/apply-contact-info",
                "sample_response_code": "200",
                "sample_request_id": "-",
                "sample_trace": "[8d37ace7543eec62c9584f208eb6d3ec,1710626010027d40],normal",
                "sample_time": "2026-12-16 15:47:17.927",
            },
            {
                "topic": "c2b-recycle-platform-service",
                "host": "c2b-recycle-platform-service.java-service.svc.cluster.local:8080",
                "userAgent": "Mozilla/5.0 (ARTEX)",
                "xForwardedFor": "-",
                "httpMethod": "GET",
                "httpCode": "200",
                "cnt": "43",
                "first_t": "2026-12-16 19:22:18.000",
                "last_t": "2026-12-16 19:27:46.344",
                "sample_path": "/c2b-recycle-platform/order/order-detail",
                "sample_response_code": "200",
                "sample_request_id": "-",
                "sample_trace": "[8d37ace7543eec62c9584f208eb6d3ec,f863170522c4cf1a],normal",
                "sample_time": "2026-12-16 19:27:46.344",
            },
        ],
        top_paths=[
            {
                "topic": "c2b-recycle-platform-service",
                "host": "c2b-recycle-platform-service.java-service.svc.cluster.local:8080",
                "httpMethod": "GET",
                "path": "/c2b-recycle-platform/order/order-detail",
                "cnt": "43",
            }
        ],
    )
    grafana = FakeGrafanaClient(
        responses={
            ("dfxosjify1og0e", "primary"): [
                {
                    "app": "paipai-gateway",
                    "authority": "jdgw-src.aihuishou.com",
                    "route_name": "gateway-jd-5888",
                    "upstream_cluster": "outbound|8080|v1|gateway-jd.java-service.svc.cluster.local",
                    "user_agent": "Mozilla/5.0 ARTEX",
                    "x_forwarded_for": "103.217.190.132",
                    "response_code": "200",
                    "status_code": "200",
                    "cnt": "499",
                    "no_waf_cnt": "499",
                    "first_ms": "1797407238040",
                    "last_ms": "1797407434103",
                    "sample_method": "POST",
                    "sample_path": "/gateway-jd/internal/privacy/apply-contact-info",
                    "sample_request_id": "55e865ae-9281-9d58-acdf-f1803ae2688b",
                    "sample_time": "2026-12-16T07:47:17.926Z",
                },
                {
                    "app": "paipai-gateway",
                    "authority": "jdgw.aihuishou.com",
                    "route_name": "gateway-jd-5886",
                    "upstream_cluster": "outbound|8080|v2|gateway-jd.java-service.svc.cluster.local",
                    "user_agent": "Mozilla/5.0 (ARTEX)",
                    "x_forwarded_for": "115.190.125.129",
                    "response_code": "200",
                    "status_code": "200",
                    "cnt": "97",
                    "no_waf_cnt": "97",
                    "first_ms": "1797420138191",
                    "last_ms": "1797420467288",
                    "sample_method": "GET",
                    "sample_path": "/gateway-jd/JDV4/multi-category/order/merchandises/inspection-report?orderNo=../order/order-detail",
                    "sample_request_id": "94f009db-336f-9de6-a26a-f6781d9dd250",
                    "sample_time": "2026-12-16T11:27:46.339Z",
                },
            ],
            ("dfxosjify1og0e", "top_paths"): [
                {
                    "app": "paipai-gateway",
                    "authority": "jdgw-src.aihuishou.com",
                    "route_name": "gateway-jd-5888",
                    "upstream_cluster": "outbound|8080|v1|gateway-jd.java-service.svc.cluster.local",
                    "method": "POST",
                    "base_path": "/gateway-jd/internal/privacy/apply-contact-info",
                    "sample_full_path": "/gateway-jd/internal/privacy/apply-contact-info",
                    "cnt": "499",
                }
            ],
        }
    )
    notifier = FakeNotifier()

    outcome, code = am.run_monitor(
        window=win,
        tls_client=tls,
        grafana_client=grafana,
        notifier=notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )

    assert code == 0
    assert outcome["scan_status"] == "detected"
    assert outcome["status"] == "sent"
    assert outcome["message_id"] == "om_msg_1"
    md = outcome["feishu_markdown"]
    assert "发现疑似攻击/扫描" in md
    assert "jdgw-src.aihuishou.com" in md
    assert "gateway-jd-5888" in md
    assert "未经过 WAF（直连源站）" in md
    assert "jdgw.aihuishou.com" in md
    assert "c2b-recycle-platform-service" in md
    assert "55e865ae-9281-9d58-acdf-f1803ae2688b" in md
    assert "8d37ace7543eec62c9584f208eb6d3ec" in md
    assert (tmp_path / "archive" / "artex-2026-12-17-12.md").is_file()
    assert (tmp_path / "archive" / "artex-2026-12-17-12.json").is_file()

    # Second run on same hour slot is idempotent and does not re-send.
    outcome2, code2 = am.run_monitor(
        window=win,
        tls_client=tls,
        grafana_client=grafana,
        notifier=notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code2 == 0
    assert outcome2["status"] == "already_sent"
    assert len(notifier.calls) == 1

    # Next hour slot sends independently without being blocked by the prior hour.
    next_hour = am.resolve_window(now=datetime(2026, 12, 17, 13, 0, 5, tzinfo=am.TIMEZONE))
    outcome3, code3 = am.run_monitor(
        window=next_hour,
        tls_client=tls,
        grafana_client=grafana,
        notifier=notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code3 == 0
    assert outcome3["status"] == "sent"
    assert len(notifier.calls) == 2
    assert (tmp_path / "archive" / "artex-2026-12-17-13.md").is_file()


def test_all_service_threats_and_pay_service_callback_report(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 23, 12, 0, 10, tzinfo=am.TIMEZONE))
    tls = FakeTlsClient(
        scanner_ua_rows=[
            {
                "topic": "cooperator-openapi",
                "host": "cooperator-openapi.aihuishou.com",
                "userAgent": "ahs-security-test-jdaipts-fanxisheng",
                "client_ip": "116.196.123.156",
                "httpMethod": "GET",
                "httpCode": "200",
                "cnt": "1432",
                "first_t": "2026-12-23 11:00:00",
                "last_t": "2026-12-23 11:30:00",
                "sample_path": "/cooperator-openapi/shop/%252e%252e/shop/1",
                "sample_trace": "[aaaa1111bbbb2222,1234],normal",
            }
        ],
        exploit_path_rows=[
            {
                "topic": "pay-service",
                "host": "3rdgate.aihuishou.com",
                "httpMethod": "GET",
                "base_path": "/pay-service/notification/%252e%252e%252fdefray/supported-bank-query",
                "httpCode": "200",
                "cnt": "1",
                "uniq_ip": "1",
                "first_t": "2026-12-23 11:34:00",
                "last_t": "2026-12-23 11:34:00",
                "sample_ip": "121.226.17.76",
                "sample_ua": "Mozilla/5.0 Chrome/120",
                "sample_path": "/pay-service/notification/%252e%252e%252fdefray/supported-bank-query",
                "sample_trace": "[deadbeef11112222,9999],normal",
            },
            {
                "topic": "short-url-service",
                "host": "ahs.pub",
                "httpMethod": "GET",
                "base_path": "/short-url-service/redirect/geoserver/ows",
                "httpCode": "200",
                "cnt": "4",
                "uniq_ip": "2",
                "first_t": "2026-12-23 09:00:00",
                "last_t": "2026-12-23 10:00:00",
                "sample_ip": "106.15.38.60",
                "sample_ua": "Mozilla/5.0 Chrome/59",
                "sample_path": "/short-url-service/redirect/geoserver/ows",
                "sample_trace": "[feedface33334444,8888],normal",
            },
        ],
        pay_summary_rows=[
            {
                "host": "3rdgate.aihuishou.com",
                "httpMethod": "POST",
                "base_path": "/pay-service/notification/baofu/app/notify",
                "httpCode": "200",
                "cnt": "9825",
                "uniq_ip": "2",
                "sample_ua": "Apache-HttpClient/4.5.14",
                "first_t": "2026-12-22 12:01:00",
                "last_t": "2026-12-23 11:59:00",
            },
            {
                "host": "3rdgate.aihuishou.com",
                "httpMethod": "POST",
                "base_path": "/pay-service/notification/allin-pay/transfer/notify",
                "httpCode": "200",
                "cnt": "6450",
                "uniq_ip": "4",
                "sample_ua": "Apache-HttpClient/4.5.13",
                "first_t": "2026-12-22 12:02:00",
                "last_t": "2026-12-23 11:58:00",
            },
            # Internal BI decrypt must be excluded from payment callback totals
            {
                "host": "3rdgate-bi.aihuishou.com",
                "httpMethod": "POST",
                "base_path": "/pay-service/decryption/decrypt",
                "httpCode": "200",
                "cnt": "67",
                "uniq_ip": "1",
                "sample_ua": "Apache-HttpClient/4.5.6",
                "first_t": "2026-12-23 08:00:00",
                "last_t": "2026-12-23 08:05:00",
            },
        ],
        pay_anomaly_rows=[
            {
                "host": "3rdgate.aihuishou.com",
                "httpMethod": "GET",
                "path": "/pay-service/notification/%252e%252e%252fdefray/supported-bank-query",
                "httpCode": "200",
                "responseCode": "200",
                "client_ip": "121.226.17.76",
                "userAgent": "Mozilla/5.0 Chrome/120",
                "cnt": "1",
                "first_t": "2026-12-23 11:34:00",
                "last_t": "2026-12-23 11:34:00",
                "sample_trace": "[deadbeef11112222,9999],normal",
                "sample_request_id": "-",
            },
            {
                "host": "3rdgate-bi.aihuishou.com",
                "httpMethod": "POST",
                "path": "/pay-service/decryption/decrypt",
                "httpCode": "200",
                "responseCode": "200",
                "client_ip": "10.196.208.31",
                "userAgent": "Apache-HttpClient/4.5.6",
                "cnt": "67",
                "first_t": "2026-12-23 08:00:00",
                "last_t": "2026-12-23 08:05:00",
                "sample_trace": "-",
                "sample_request_id": "-",
            },
            {
                "host": "silk-road.aihuishou.com",
                "httpMethod": "POST",
                "path": "/pay-service/currency-list",
                "httpCode": "200",
                "responseCode": "200",
                "client_ip": "-",
                "userAgent": "Apache-HttpClient/4.5.13",
                "cnt": "2",
                "first_t": "2026-12-23 09:00:00",
                "last_t": "2026-12-23 09:01:00",
                "sample_trace": "-",
                "sample_request_id": "-",
            },
        ],
    )
    grafana = FakeGrafanaClient(
        responses={
            ("afz77qtgxm48wb", "scanner_ua"): [
                {
                    "app": "",
                    "authority": "golden-gate.aihuishou.com",
                    "route_name": "null",
                    "upstream_cluster": "null",
                    "user_agent": "gobuster/3.8.2",
                    "client_ip": "172.30.176.111",
                    "response_code": "404",
                    "status_code": "",
                    "cnt": "4752",
                    "no_waf_cnt": "4752",
                    "first_ms": "1797993400000",
                    "last_ms": "1798005663000",
                    "sample_method": "GET",
                    "sample_path": "/.git/index",
                    "sample_request_id": "req-gobuster-1",
                },
                {
                    "app": "",
                    "authority": "golden-gate.aihuishou.com",
                    "route_name": "golden-gate-route",
                    "upstream_cluster": "outbound|8080||golden-gate-service.java-service.svc.cluster.local",
                    "user_agent": "ahs-security-test-jdaipts-fanxisheng",
                    "client_ip": "172.30.176.131",
                    "response_code": "200",
                    "status_code": "200",
                    "cnt": "200",
                    "no_waf_cnt": "200",
                    "first_ms": "1797993400000",
                    "last_ms": "1798005663000",
                    "sample_method": "GET",
                    "sample_path": "/golden-gate-service/actuator/env",
                    "sample_request_id": "req-sec-1",
                },
            ],
            ("afz77qtgxm48wb", "burst_4xx"): [
                {
                    "client_ip": "172.30.176.131",
                    "app": "",
                    "authority": "golden-gate.aihuishou.com",
                    "upstream_cluster": "null",
                    "response_code": "404",
                    "cnt": "75302",
                    "uniq_paths": "47527",
                    "no_waf_cnt": "75302",
                    "first_ms": "1797940687322",
                    "last_ms": "1798005663629",
                    "sample_ua": "Mozilla/5.0 Chrome/100",
                    "sample_path": "/w/api.php",
                    "sample_request_id": "req-burst-1",
                }
            ],
            ("dfxosjify1og0e", "pay_notify"): [
                # Active double-encoded path traversal on 3rdgate
                {
                    "app": "third-gateway",
                    "authority": "3rdgate.aihuishou.com",
                    "route_name": "pay-service-1174",
                    "upstream_cluster": "outbound|8080|v1|pay-service.java-service.svc.cluster.local",
                    "method": "GET",
                    "path": "/pay-service-notify/..%252fdefray/supported-bank-query",
                    "response_code": "500",
                    "status_code": "200",
                    "client_ip": "121.226.17.85",
                    "user_agent": "Mozilla/5.0 Chrome/120",
                    "cnt": "1",
                    "no_waf_cnt": "0",
                    "first_ms": "1798004220085",
                    "last_ms": "1798004220085",
                    "sample_request_id": "req-pay-trav-1",
                },
                # Deprecated endpoint + TESTMCH GET enumeration
                {
                    "app": "third-gateway",
                    "authority": "3rdgate.aihuishou.com",
                    "route_name": "pay-service-1174",
                    "upstream_cluster": "outbound|8080|v1|pay-service.java-service.svc.cluster.local",
                    "method": "GET",
                    "path": "/pay-service-notify/ping-an/bank/quickPay",
                    "response_code": "200",
                    "status_code": "405",
                    "client_ip": "220.201.83.107",
                    "user_agent": "Mozilla/5.0 Chrome/139.0.0.0",
                    "cnt": "1",
                    "no_waf_cnt": "0",
                    "first_ms": "1798008309287",
                    "last_ms": "1798008309287",
                    "sample_request_id": "req-pay-quick-1",
                },
                # Legitimate JD browser redirect (must be ignored!)
                {
                    "app": "third-gateway",
                    "authority": "3rdgate.aihuishou.com",
                    "route_name": "pay-service-1174",
                    "upstream_cluster": "outbound|8080|v1|pay-service.java-service.svc.cluster.local",
                    "method": "POST",
                    "path": "/pay-service-notify/jd/tradePay/page/111209020036/abc",
                    "response_code": "302",
                    "status_code": "200",
                    "client_ip": "1.198.215.170",
                    "user_agent": "Mozilla/5.0 Android Chrome/114",
                    "cnt": "5",
                    "no_waf_cnt": "0",
                    "first_ms": "1797942528629",
                    "last_ms": "1797965662880",
                    "sample_request_id": "req-jd-legit",
                },
                # Normal AllinPay business error 500 (must go to callback_error_summary, NOT attack!)
                {
                    "app": "third-gateway",
                    "authority": "3rdgate.aihuishou.com",
                    "route_name": "pay-service-1174",
                    "upstream_cluster": "outbound|8080|v1|pay-service.java-service.svc.cluster.local",
                    "method": "POST",
                    "path": "/pay-service-notify/allin-pay/recharge/notify",
                    "response_code": "200",
                    "status_code": "500",
                    "client_ip": "117.184.121.4",
                    "user_agent": "Apache-HttpClient/4.5.13",
                    "cnt": "18",
                    "no_waf_cnt": "0",
                    "first_ms": "1797923452681",
                    "last_ms": "1798006184529",
                    "sample_request_id": "req-allin-err",
                },
            ],
            ("dfxosjify1og0e", "pay_probe"): [
                {
                    "app": "third-gateway",
                    "authority": "3rdgate.aihuishou.com",
                    "route_name": "null",
                    "upstream_cluster": "null",
                    "method": "GET",
                    "base_path": "/pay-service/defray/detail/999999",
                    "response_code": "404",
                    "status_code": "",
                    "client_ip": "114.216.229.178",
                    "user_agent": "Mozilla/5.0 Chrome/120",
                    "cnt": "2",
                    "no_waf_cnt": "0",
                    "first_ms": "1798003918856",
                    "last_ms": "1798003918856",
                    "sample_path": "/pay-service/defray/detail/999999",
                    "sample_request_id": "req-pay-probe-1",
                }
            ],
        }
    )

    outcome, code = am.run_monitor(
        window=win,
        tls_client=tls,
        grafana_client=grafana,
        notifier=None,
        no_send=True,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code == 0
    report = outcome["report"]
    assert report["status"] == "detected"
    assert report["alert_level"] == "external_attack"

    # All-service separation: external vs internal security tests
    threats = report["all_service_threats"]
    ext_names = [item["service"] for item in threats["external_services"]]
    int_names = [item["service"] for item in threats["internal_test_services"]]
    assert "pay-service" in ext_names
    assert "golden-gate-service" in ext_names
    assert "short-url-service" in ext_names
    assert "cooperator-openapi" in int_names
    assert "golden-gate-service" in int_names
    # pay-service critical traversal must rank at top with confirmed_risk verdict
    assert ext_names[0] == "pay-service"
    by_svc = {item["service"]: item for item in threats["external_services"]}
    assert by_svc["pay-service"]["verdict_code"] == "confirmed_risk"
    assert by_svc["pay-service"]["real_penetration"] is True
    assert by_svc["pay-service"]["leak_risk"] == "高风险"
    assert by_svc["short-url-service"]["verdict_code"] == "need_check"
    assert by_svc["short-url-service"]["real_penetration"] is True
    assert by_svc["short-url-service"]["leak_risk"] == "待确认"
    assert by_svc["golden-gate-service"]["verdict_code"] == "gw_blocked"
    assert by_svc["golden-gate-service"]["real_penetration"] is False
    assert by_svc["golden-gate-service"]["leak_risk"] == "无泄露风险"
    assert threats["confirmed_risk_count"] == 1
    assert threats["need_check_count"] == 1
    assert threats["safe_blocked_count"] == 1

    # Dedicated pay-service payment callback metrics & per-group forensic verdicts
    pay = report["pay_service_callbacks"]
    assert pay["total_callbacks"] == 9825 + 6450  # internal BI decrypt excluded
    assert pay["path_traversal_hits"] == 2  # 1 app + 1 gw
    assert pay["external_attack_hits"] == 5  # 2 traversal + 1 quickPay + 2 gateway 404 probe (legit JD 302 & AllinPay 500 excluded)
    assert pay["callback_error_hits"] == 18
    assert len(pay["callback_error_summary"]) == 1
    pay_groups = {g["anomaly_type"]: g for g in pay["attack_groups"]}
    assert pay_groups["path_traversal"]["verdict_code"] == "confirmed_risk"
    assert pay_groups["path_traversal"]["real_penetration"] is True
    assert pay_groups["path_traversal"]["leak_risk"] == "高风险"
    assert pay_groups["deprecated_or_fuzz"]["verdict_code"] == "app_rejected"
    assert pay_groups["deprecated_or_fuzz"]["real_penetration"] is False
    assert pay_groups["gateway_probe"]["verdict_code"] == "gw_blocked"
    assert pay_groups["gateway_probe"]["real_penetration"] is False

    md = outcome["feishu_markdown"]
    assert "全服务扫描与攻击统计（所有服务）" in md
    assert "`pay-service` 支付回调安全与风险（单独列出）" in md
    assert "路径穿越绕过" in md
    assert "有穿透·查泄露" in md
    # Normal successful callbacks must NOT clutter Feishu push (archived locally only)
    assert "宝付 (baofu)" not in md
    assert "通联 (allin-pay)" not in md
    assert "内部安全测试" in md
    assert "allin-pay/recharge/notify" in md
    assert "jd/tradePay/page" not in md

    archive_md = (tmp_path / "archive" / "artex-2026-12-23-12.md").read_text(encoding="utf-8")
    assert "## 二、全服务扫描与攻击统计（所有服务）" in archive_md
    assert "## 三、`pay-service` 支付回调专项统计" in archive_md
    assert "宝付 (baofu)" in archive_md
    assert "deadbeef11112222" in archive_md
    assert "有穿透·查泄露" in archive_md

    # Verify Card 2.0 layout: 5-column non-clipping table, NO successful pay callback table, NO 数据源核验/完整归档!
    card = outcome["feishu_card"]
    card_json = json.dumps(card, ensure_ascii=False)
    assert card["schema"] == "2.0"
    assert card["config"]["width_mode"] == "fill"
    assert card["header"]["template"] == "red"
    assert card["header"]["text_tag_list"][0]["text"]["content"] == "高危·有真实穿透"
    assert "数据源核验" not in card_json
    assert "完整归档" not in card_json
    assert "artex-2026-12-23" not in card_json
    assert "数据源核验" not in md
    assert "完整归档" not in md
    top_tags = [el["tag"] for el in card["body"]["elements"]]
    assert top_tags.count("table") == 1
    assert "collapsible_panel" in top_tags
    ext_table = [el for el in card["body"]["elements"] if el["tag"] == "table"][0]
    assert [col["name"] for col in ext_table["columns"]] == ["risk", "service", "category", "hits", "verdict"]
    assert "路径穿越绕过" in card_json
    assert "有穿透·查泄露" in card_json
    assert "pay-service 回调风险" in card_json
    assert "宝付" not in card_json
    assert "通联" not in card_json
    assert "allin-pay/recharge/notify" in card_json


def test_merges_k8s_and_topic_names_and_filters_internal_pod_swagger(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 23, 16, 0, 5, tzinfo=am.TIMEZONE))
    tls = FakeTlsClient(
        exploit_path_rows=[
            # Same public authority open.aihuishou.com as GW ahs-xiaomi-service -> must merge!
            {
                "topic": "ahs-xiaomi",
                "host": "open.aihuishou.com",
                "httpMethod": "GET",
                "base_path": "/ahs-xiaomi/open-api/nacos/",
                "httpCode": "401",
                "cnt": "7",
                "uniq_ip": "1",
                "first_t": "2026-12-23 15:28:10",
                "last_t": "2026-12-23 15:28:11",
                "sample_ip": "116.196.95.202",
                "sample_ua": "Mozilla/5.0 Chrome/120",
                "sample_path": "/ahs-xiaomi/open-api/nacos/",
                "sample_trace": "[1111aaaa2222bbbb,1],normal",
            },
            # Internal pod-to-pod OpenAPI fetch (cluster.local + IP=-) -> must be ignored!
            {
                "topic": "recycle-business-center",
                "host": "recycle-business-center.java-service.svc.cluster.local:8080",
                "httpMethod": "GET",
                "base_path": "/recycle-business-center/v3/api-docs",
                "httpCode": "200",
                "cnt": "1",
                "uniq_ip": "0",
                "first_t": "2026-12-23 15:18:48",
                "last_t": "2026-12-23 15:18:48",
                "sample_ip": "-",
                "sample_ua": "Java/1.8.0_332",
                "sample_path": "/recycle-business-center/v3/api-docs",
                "sample_trace": "[9999aaaa8888bbbb,1],normal",
            },
        ]
    )
    grafana = FakeGrafanaClient(
        responses={
            ("dfxosjify1og0e", "exploit_paths"): [
                {
                    "app": "open-gateway",
                    "authority": "open.aihuishou.com",
                    "route_name": "ahs-xiaomi-route",
                    "upstream_cluster": "outbound|8080|v1|ahs-xiaomi-service.java-service.svc.cluster.local",
                    "method": "GET",
                    "base_path": "/nacos",
                    "response_code": "401",
                    "status_code": "401",
                    "cnt": "7",
                    "uniq_ip": "1",
                    "no_waf_cnt": "0",
                    "first_ms": "1798010890000",
                    "last_ms": "1798010891000",
                    "sample_ip": "116.196.95.202",
                    "sample_ua": "Mozilla/5.0 Chrome/120",
                    "sample_path": "/nacos",
                    "sample_request_id": "req-nacos-1",
                }
            ]
        }
    )
    outcome, code = am.run_monitor(
        window=win,
        tls_client=tls,
        grafana_client=grafana,
        notifier=None,
        no_send=True,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code == 0
    ext_services = outcome["report"]["all_service_threats"]["external_services"]
    names = [item["service"] for item in ext_services]
    assert names == ["ahs-xiaomi-service"]
    assert ext_services[0]["gw_hits"] == 7
    assert ext_services[0]["app_hits"] == 7
    assert ext_services[0]["verdict_code"] == "app_rejected"
    assert ext_services[0]["real_penetration"] is False
    assert ext_services[0]["leak_risk"] == "无泄露风险"


def test_forensic_verdicts_spa_fallback_bare_ip_and_business_404_render_calm_card(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 23, 16, 0, 5, tzinfo=am.TIMEZONE))
    tls = FakeTlsClient(
        exploit_path_rows=[
            # sj-api returns HTTP 200 with business responseCode=404 -> app_rejected (no real penetration!)
            {
                "topic": "sj-api",
                "host": "sj-api.aihuishou.com",
                "httpMethod": "GET",
                "base_path": "/sj-api/notify/%252e%252e/user/info",
                "httpCode": "200",
                "sample_response_code": "404",
                "cnt": "2",
                "uniq_ip": "1",
                "first_t": "2026-12-23 15:20:00",
                "last_t": "2026-12-23 15:20:01",
                "sample_ip": "1.2.3.4",
                "sample_ua": "Mozilla/5.0 Chrome/120",
                "sample_path": "/sj-api/notify/%252e%252e/user/info",
                "sample_trace": "[aaaa2222bbbb3333,1],normal",
            }
        ]
    )
    grafana = FakeGrafanaClient(
        responses={
            ("dfxosjify1og0e", "exploit_paths"): [
                # 1. pay-h5 SPA matching homepage baseline 1718B
                {
                    "app": "fe-gateway",
                    "authority": "pay.aihuishou.com",
                    "route_name": "pay-h5-3150",
                    "upstream_cluster": "outbound|8080|jke-normal|pay-h5.js-service.svc.cluster.local",
                    "method": "GET",
                    "base_path": "/nacos/v1/auth/users",
                    "response_code": "200",
                    "status_code": "",
                    "cnt": "3",
                    "uniq_ip": "1",
                    "no_waf_cnt": "0",
                    "first_ms": "1798010890000",
                    "last_ms": "1798010891000",
                    "sample_ip": "116.196.95.202",
                    "sample_ua": "Mozilla/5.0 Chrome/120",
                    "sample_path": "/nacos/v1/auth/users",
                    "sample_bytes": "1718",
                    "sample_request_id": "req-payh5-1",
                },
                # 2. enterprise-website SPA without homepage 200 baseline, uniform 1312B across 2 paths
                {
                    "app": "fe-gateway",
                    "authority": "www.atrenew.com",
                    "route_name": "enterprise-website-3057",
                    "upstream_cluster": "outbound|8080|jke-normal|enterprise-website.js-service.svc.cluster.local",
                    "method": "GET",
                    "base_path": "/swagger/",
                    "response_code": "200",
                    "status_code": "",
                    "cnt": "1",
                    "uniq_ip": "1",
                    "no_waf_cnt": "0",
                    "first_ms": "1798010890000",
                    "last_ms": "1798010890000",
                    "sample_ip": "127.0.0.1",
                    "sample_ua": "curl/8.7.1",
                    "sample_path": "/swagger/",
                    "sample_bytes": "1312",
                    "sample_request_id": "req-ew-1",
                },
                {
                    "app": "fe-gateway",
                    "authority": "www.atrenew.com",
                    "route_name": "enterprise-website-3057",
                    "upstream_cluster": "outbound|8080|jke-normal|enterprise-website.js-service.svc.cluster.local",
                    "method": "GET",
                    "base_path": "/wp-login.php",
                    "response_code": "200",
                    "status_code": "",
                    "cnt": "1",
                    "uniq_ip": "1",
                    "no_waf_cnt": "0",
                    "first_ms": "1798010891000",
                    "last_ms": "1798010891000",
                    "sample_ip": "127.0.0.1",
                    "sample_ua": "curl/8.7.1",
                    "sample_path": "/wp-login.php",
                    "sample_bytes": "1312",
                    "sample_request_id": "req-ew-2",
                },
                # 3. Bare IP unrouted 404
                {
                    "app": "sun-gateway",
                    "authority": "47.75.120.243",
                    "route_name": "null",
                    "upstream_cluster": "null",
                    "method": "GET",
                    "base_path": "/.env",
                    "response_code": "404",
                    "status_code": "",
                    "cnt": "1",
                    "uniq_ip": "1",
                    "no_waf_cnt": "1",
                    "first_ms": "1798010892000",
                    "last_ms": "1798010892000",
                    "sample_ip": "101.132.133.195",
                    "sample_ua": "curl/8.0",
                    "sample_path": "/.env",
                    "sample_bytes": "0",
                    "sample_request_id": "req-bareip-1",
                },
                # 4. Matching GW 200 row for sj-api whose TLS access row proved responseCode=404
                {
                    "app": "api-gateway",
                    "authority": "sj-api.aihuishou.com",
                    "route_name": "sj-api-route",
                    "upstream_cluster": "outbound|8080|v1|sj-api.java-service.svc.cluster.local",
                    "method": "GET",
                    "base_path": "/sj-api/notify/%252e%252e/user/info",
                    "response_code": "200",
                    "status_code": "",
                    "cnt": "2",
                    "uniq_ip": "1",
                    "no_waf_cnt": "0",
                    "first_ms": "1798010893000",
                    "last_ms": "1798010894000",
                    "sample_ip": "1.2.3.4",
                    "sample_ua": "Mozilla/5.0 Chrome/120",
                    "sample_path": "/sj-api/notify/%252e%252e/user/info",
                    "sample_bytes": "64",
                    "sample_request_id": "req-sjapi-1",
                },
            ],
            ("dfxosjify1og0e", "spa_baseline"): [
                {"authority": "pay.aihuishou.com", "bytes_sent": "1718", "cnt": "200"},
            ],
        }
    )

    outcome, code = am.run_monitor(
        window=win,
        tls_client=tls,
        grafana_client=grafana,
        notifier=None,
        no_send=True,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code == 0
    threats = outcome["report"]["all_service_threats"]
    assert threats["confirmed_risk_count"] == 0
    assert threats["need_check_count"] == 0
    assert threats["safe_blocked_count"] == 4
    by_svc = {item["service"]: item for item in threats["external_services"]}

    assert by_svc["pay-h5"]["verdict_code"] == "spa_fallback"
    assert by_svc["pay-h5"]["real_penetration"] is False
    assert "1,718B" in by_svc["pay-h5"]["verdict_reason"]

    assert by_svc["enterprise-website"]["verdict_code"] == "spa_fallback"
    assert by_svc["enterprise-website"]["real_penetration"] is False
    assert "1,312B" in by_svc["enterprise-website"]["verdict_reason"]

    assert by_svc["47.75.120.243"]["verdict_code"] == "gw_blocked"
    assert by_svc["47.75.120.243"]["real_penetration"] is False
    assert "裸 IP" in by_svc["47.75.120.243"]["verdict_reason"]

    assert by_svc["sj-api"]["verdict_code"] == "app_rejected"
    assert by_svc["sj-api"]["real_penetration"] is False
    assert by_svc["sj-api"]["leak_risk"] == "无泄露风险"

    # Card uses calm turquoise header when 100% of external scans are verified safe
    card = outcome["feishu_card"]
    card_json = json.dumps(card, ensure_ascii=False)
    assert card["header"]["template"] == "turquoise"
    assert card["header"]["text_tag_list"][0]["text"]["content"] == "有扫描·无穿透"
    assert "0 实险 · 全部无穿透" in card_json
    ext_table = [el for el in card["body"]["elements"] if el["tag"] == "table"][0]
    assert [col["name"] for col in ext_table["columns"]] == ["risk", "service", "category", "hits", "verdict"]
    assert "(SPA)" in card_json
    assert "无穿透·SPA兜底" in card_json
    assert "无穿透·网关拦截" in card_json
    assert "无穿透·应用拦截" in card_json
    assert "展开逐项细追结论与日志证据" in card_json


def test_oss_sensitive_file_200_without_baseline_triggers_need_check(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 23, 16, 0, 5, tzinfo=am.TIMEZONE))
    grafana = FakeGrafanaClient(
        responses={
            ("dfxosjify1og0e", "exploit_paths"): [
                {
                    "app": "fe-gateway",
                    "authority": "aihuishou-internal.oss-cn-hangzhou.aliyuncs.com",
                    "route_name": "oss-route-1",
                    "upstream_cluster": "outbound|443||aihuishou-internal.oss-cn-hangzhou.aliyuncs.com",
                    "method": "GET",
                    "base_path": "/.env",
                    "response_code": "200",
                    "status_code": "",
                    "cnt": "1",
                    "uniq_ip": "1",
                    "no_waf_cnt": "0",
                    "first_ms": "1798010890000",
                    "last_ms": "1798010890000",
                    "sample_ip": "8.8.8.8",
                    "sample_ua": "curl/8.0",
                    "sample_path": "/.env",
                    "sample_bytes": "2048",
                    "sample_request_id": "req-oss-env",
                }
            ],
            ("dfxosjify1og0e", "spa_baseline"): [
                {"authority": "aihuishou-internal.oss-cn-hangzhou.aliyuncs.com", "bytes_sent": "712", "cnt": "100"},
            ],
        }
    )
    outcome, code = am.run_monitor(
        window=win,
        tls_client=FakeTlsClient(),
        grafana_client=grafana,
        notifier=None,
        no_send=True,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code == 0
    item = outcome["report"]["all_service_threats"]["external_services"][0]
    assert item["verdict_code"] == "need_check"
    assert item["real_penetration"] is True
    assert item["leak_risk"] == "待确认"
    assert outcome["feishu_card"]["header"]["template"] == "orange"
    assert outcome["feishu_card"]["header"]["text_tag_list"][0]["text"]["content"] == "200·待确认"


def test_internal_test_only_uses_distinct_alert_level(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 23, 12, 0, 5, tzinfo=am.TIMEZONE))
    tls = FakeTlsClient(
        scanner_ua_rows=[
            {
                "topic": "dubai-gateway",
                "host": "dubai.aihuishou.com",
                "userAgent": "ahs-security-test-jdaipts-fanxisheng",
                "client_ip": "116.196.123.156",
                "httpMethod": "GET",
                "httpCode": "404",
                "cnt": "20",
                "first_t": "2026-12-23 11:00:00",
                "last_t": "2026-12-23 11:05:00",
                "sample_path": "/dubai/test",
                "sample_trace": "[1111222233334444,1],normal",
            }
        ]
    )
    outcome, code = am.run_monitor(
        window=win,
        tls_client=tls,
        grafana_client=FakeGrafanaClient(),
        notifier=None,
        no_send=True,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code == 0
    assert outcome["report"]["status"] == "detected"
    assert outcome["report"]["alert_level"] == "internal_test_only"
    assert "仅见内部安全测试" in outcome["feishu_markdown"]


def test_clean_scan_still_sends_daily_brief_with_pay_callback_stats(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 5, tzinfo=am.TIMEZONE))
    notifier = FakeNotifier()
    tls = FakeTlsClient(
        pay_summary_rows=[
            {
                "host": "3rdgate.aihuishou.com",
                "httpMethod": "POST",
                "base_path": "/pay-service/notification/wechat/v3/pay/1231712802",
                "httpCode": "200",
                "cnt": "1428",
                "uniq_ip": "8",
                "sample_ua": "Mozilla/4.0",
                "first_t": "2026-12-16 12:00:00",
                "last_t": "2026-12-17 11:59:00",
            }
        ]
    )
    outcome, code = am.run_monitor(
        window=win,
        tls_client=tls,
        grafana_client=FakeGrafanaClient(),
        notifier=notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code == 0
    assert outcome["scan_status"] == "clean"
    assert outcome["status"] == "sent"
    assert "未发现攻击" in outcome["feishu_markdown"]
    assert "0 命中" in outcome["feishu_markdown"]
    assert "`pay-service` 支付回调安全与风险（单独列出）" in outcome["feishu_markdown"]
    assert "微信支付 (wechat)" not in outcome["feishu_markdown"]
    card_json = json.dumps(outcome["feishu_card"], ensure_ascii=False)
    assert "微信支付" not in card_json
    assert "无外部攻击、路径穿越或异常探测" in card_json
    assert len(notifier.calls) == 1


def test_source_failure_is_never_disguised_as_clean(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 5, tzinfo=am.TIMEZONE))
    notifier = FakeNotifier()
    outcome, code = am.run_monitor(
        window=win,
        tls_client=FakeTlsClient(error="TLS access 查询超时"),
        grafana_client=FakeGrafanaClient(),
        notifier=notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code == 2
    assert outcome["scan_status"] == "degraded"
    assert outcome["status"] == "sent"
    assert "无法确认近 1 小时无 ARTEX 攻击" in outcome["feishu_markdown"]
    assert "TLS access 查询超时" in outcome["feishu_markdown"]


def test_tls_client_reads_file_auto_artifact_on_large_output(tmp_path, monkeypatch):
    def fake_run(argv, **kwargs):
        out_dir = argv[argv.index("--output-dir") + 1]
        art_file = tmp_path / "artifact.json"
        assert str(out_dir).startswith(str(tmp_path))
        art_file.write_text(
            json.dumps(
                {
                    "status": "success",
                    "data": {
                        "ResultStatus": "complete",
                        "AnalysisResult": {"Data": [{"topic": "pay-service", "cnt": "3"}]},
                    },
                }
            ),
            encoding="utf-8",
        )
        return CompletedProcess(
            argv,
            0,
            stdout=json.dumps(
                {
                    "status": "success",
                    "data": None,
                    "artifacts": [{"format": "json", "path": str(art_file)}],
                }
            ),
            stderr="",
        )

    monkeypatch.setattr(am.subprocess, "run", fake_run)
    client = am.TlsAccessClient(ve_binary="/usr/local/bin/ve", output_base_dir=tmp_path)
    win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 0, tzinfo=am.TIMEZONE))
    rows, complete = client.query("userAgent: artex | select 1", win)
    assert complete is True
    assert rows == [{"topic": "pay-service", "cnt": "3"}]


def test_rolling_manual_send_does_not_block_formal_hourly_run(tmp_path):
    rolling_win = am.resolve_window(now=datetime(2026, 12, 17, 11, 45, 0, tzinfo=am.TIMEZONE), hours=1)
    hourly_win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 5, tzinfo=am.TIMEZONE))
    notifier = FakeNotifier()

    first, code1 = am.run_monitor(
        window=rolling_win,
        tls_client=FakeTlsClient(),
        grafana_client=FakeGrafanaClient(),
        notifier=notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code1 == 0
    assert first["status"] == "sent"
    assert (tmp_path / "deliveries" / "2026-12-17-1145-manual.json").is_file()
    assert not (tmp_path / "deliveries" / "2026-12-17-12.json").exists()

    second, code2 = am.run_monitor(
        window=hourly_win,
        tls_client=FakeTlsClient(),
        grafana_client=FakeGrafanaClient(),
        notifier=notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code2 == 0
    assert second["status"] == "sent"
    assert len(notifier.calls) == 2
    assert (tmp_path / "deliveries" / "2026-12-17-12.json").is_file()


def test_delivery_unknown_blocks_blind_retry(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 5, tzinfo=am.TIMEZONE))
    flaky = FakeNotifier(error="飞书消息发送超时", uncertain=True)
    res1, code1 = am.run_monitor(
        window=win,
        tls_client=FakeTlsClient(),
        grafana_client=FakeGrafanaClient(),
        notifier=flaky,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code1 == 1
    assert res1["status"] == "delivery_unknown"

    ok_notifier = FakeNotifier()
    res2, code2 = am.run_monitor(
        window=win,
        tls_client=FakeTlsClient(),
        grafana_client=FakeGrafanaClient(),
        notifier=ok_notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code2 == 2
    assert res2["status"] == "blocked_delivery_unknown"
    assert len(ok_notifier.calls) == 0


def test_grafana_client_parses_frames_rejects_errors_and_bypasses_intranet_proxy():
    assert am._should_bypass_proxy("https://grafana.aihuishou.com") is True
    assert am._should_bypass_proxy("https://tls-cn-shanghai.volces.com") is True
    assert am._should_bypass_proxy("https://grafana.example.com") is False

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer secret-token"
        body = json.loads(request.content)
        uid = body["queries"][0]["datasource"]["uid"]
        if uid == "bad":
            return httpx.Response(200, json=_make_grafana_payload([], [], status=500, error="boom"))
        return httpx.Response(
            200,
            json=_make_grafana_payload(
                ["app", "authority", "cnt"],
                [["paipai-gateway"], ["jdgw.aihuishou.com"], ["12"]],
            ),
        )

    client = am.GrafanaGatewayClient(
        base_url="https://grafana.example.com",
        token="secret-token",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 0, tzinfo=am.TIMEZONE))
    rows = client.query("dfxosjify1og0e", "user_agent: artex | SELECT 1", win)
    assert rows == [{"app": "paipai-gateway", "authority": "jdgw.aihuishou.com", "cnt": "12"}]
    with pytest.raises(am.ScanError, match="查询错误"):
        client.query("bad", "user_agent: artex | SELECT 1", win)


def test_lark_notifier_checks_ok_contract_and_uses_bot_stdin(monkeypatch):
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        seen["input"] = kwargs.get("input")
        return CompletedProcess(
            argv,
            0,
            stdout=json.dumps({"ok": True, "identity": "bot", "data": {"message_id": "om_123", "chat_id": "oc_1"}}),
            stderr="",
        )

    monkeypatch.setattr(am.subprocess, "run", fake_run)
    notifier = am.LarkNotifier(lark_cli_binary="/usr/local/bin/lark-cli")
    result = notifier.send_markdown("hello **artex**", idempotency_key="artex-20261217-abcdef123456")
    assert result["message_id"] == "om_123"
    assert "--as" in seen["argv"]
    assert seen["argv"][seen["argv"].index("--as") + 1] == "bot"
    assert "--markdown" in seen["argv"]
    assert seen["argv"][seen["argv"].index("--markdown") + 1] == "-"
    assert seen["input"] == "hello **artex**"

    # Interactive Card 2.0 path uses --msg-type interactive --content -
    card_res = notifier.send_card({"schema": "2.0", "header": {"title": {"tag": "plain_text", "content": "ok"}}}, idempotency_key="artex-20261217-fedcba654321")
    assert card_res["message_id"] == "om_123"
    assert "--msg-type" in seen["argv"]
    assert seen["argv"][seen["argv"].index("--msg-type") + 1] == "interactive"
    assert "--content" in seen["argv"]
    assert seen["argv"][seen["argv"].index("--content") + 1] == "-"
    assert json.loads(seen["input"])["schema"] == "2.0"

    # Non-ok envelope must raise even if exit code were 0
    monkeypatch.setattr(
        am.subprocess,
        "run",
        lambda argv, **kw: CompletedProcess(
            argv,
            0,
            stdout=json.dumps({"ok": False, "error": {"type": "authorization", "code": 99991672, "message": "denied"}}),
            stderr="",
        ),
    )
    with pytest.raises(am.DeliveryError, match="99991672"):
        notifier.send_markdown("hello", idempotency_key="artex-20261217-abcdef123456")


def test_load_grafana_config_reads_mcp_config_without_leaking(tmp_path, monkeypatch):
    monkeypatch.delenv("GRAFANA_URL", raising=False)
    monkeypatch.delenv("GRAFANA_SERVICE_ACCOUNT_TOKEN", raising=False)
    cfg = tmp_path / "mcp_config.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "grafana": {
                        "env": {
                            "GRAFANA_URL": "https://grafana.example.com/",
                            "GRAFANA_SERVICE_ACCOUNT_TOKEN": "glsa_example_token",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    url, token = am.load_grafana_config(mcp_config_path=cfg)
    assert url == "https://grafana.example.com"
    assert token == "glsa_example_token"

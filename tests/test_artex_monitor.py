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
    def __init__(self, primary_rows=None, top_paths=None, *, complete=True, error=None):
        self.primary_rows = primary_rows or []
        self.top_paths = top_paths or []
        self.complete = complete
        self.error = error
        self.queries = []

    def query(self, sql, window):
        self.queries.append((sql, window.start_ms, window.end_ms))
        if self.error:
            raise am.ScanError(self.error)
        if "group by topic, host, httpMethod, path" in sql:
            return self.top_paths, self.complete
        return self.primary_rows, self.complete


class FakeGrafanaClient:
    def __init__(self, responses=None, errors=None):
        self.responses = responses or {}
        self.errors = errors or {}
        self.queries = []

    def query(self, datasource_uid, tls_query, window):
        self.queries.append((datasource_uid, tls_query, window.start_ms, window.end_ms))
        if datasource_uid in self.errors:
            raise am.ScanError(self.errors[datasource_uid])
        if tls_query.startswith("artex |"):
            return self.responses.get((datasource_uid, "fallback"), [])
        if "GROUP BY app, authority, route_name, upstream_cluster, method, base_path" in tls_query:
            return self.responses.get((datasource_uid, "top_paths"), [])
        return self.responses.get((datasource_uid, "primary"), [])


class FakeNotifier:
    def __init__(self, *, recipient="ou_b89c9e16a3f9fb0ebd6509ab701af391", error=None, uncertain=False):
        self.recipient_open_id = recipient
        self.error = error
        self.uncertain = uncertain
        self.calls = []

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


def test_resolve_window_daily_noon_and_pre_noon_truncation():
    noon_now = datetime(2026, 12, 17, 12, 0, 5, tzinfo=am.TIMEZONE)
    win = am.resolve_window(now=noon_now)
    assert win.report_date == "2026-12-17"
    assert win.start == datetime(2026, 12, 16, 12, 0, 0, tzinfo=am.TIMEZONE)
    assert win.end == datetime(2026, 12, 17, 12, 0, 0, tzinfo=am.TIMEZONE)
    assert win.truncated_to_now is False
    assert win.is_formal_daily is True

    morning_now = datetime(2026, 12, 17, 10, 15, 0, tzinfo=am.TIMEZONE)
    early_win = am.resolve_window(now=morning_now)
    assert early_win.report_date == "2026-12-17"
    assert early_win.start == datetime(2026, 12, 16, 12, 0, 0, tzinfo=am.TIMEZONE)
    assert early_win.end == morning_now
    assert early_win.truncated_to_now is True
    assert early_win.is_formal_daily is False

    custom = am.resolve_window(
        start_iso="2026-12-16T12:00:00+08:00",
        end_iso="2026-12-17T09:00:00+08:00",
    )
    assert custom.is_formal_daily is False
    assert custom.report_date == "2026-12-17"


def test_parse_upstream_service_and_fallback_filter():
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
    assert "发现疑似攻击" in md
    assert "jdgw-src.aihuishou.com" in md
    assert "gateway-jd-5888" in md
    assert "未经过 WAF（直连源站）" in md
    assert "jdgw.aihuishou.com" in md
    assert "c2b-recycle-platform-service" in md
    assert "55e865ae-9281-9d58-acdf-f1803ae2688b" in md
    assert "8d37ace7543eec62c9584f208eb6d3ec" in md
    assert (tmp_path / "archive" / "artex-2026-12-17.md").is_file()
    assert (tmp_path / "archive" / "artex-2026-12-17.json").is_file()

    # Second run on same date is idempotent and does not re-send.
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


def test_clean_scan_still_sends_daily_brief(tmp_path):
    win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 5, tzinfo=am.TIMEZONE))
    notifier = FakeNotifier()
    outcome, code = am.run_monitor(
        window=win,
        tls_client=FakeTlsClient(),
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
    assert "无法确认今日无 ARTEX 攻击" in outcome["feishu_markdown"]
    assert "TLS access 查询超时" in outcome["feishu_markdown"]


def test_pre_noon_manual_send_does_not_block_formal_noon_run(tmp_path):
    early_win = am.resolve_window(now=datetime(2026, 12, 17, 10, 15, 0, tzinfo=am.TIMEZONE))
    noon_win = am.resolve_window(now=datetime(2026, 12, 17, 12, 0, 5, tzinfo=am.TIMEZONE))
    notifier = FakeNotifier()

    first, code1 = am.run_monitor(
        window=early_win,
        tls_client=FakeTlsClient(),
        grafana_client=FakeGrafanaClient(),
        notifier=notifier,
        archive_dir=tmp_path / "archive",
        delivery_dir=tmp_path / "deliveries",
        runtime_dir=tmp_path / "runtime",
    )
    assert code1 == 0
    assert first["status"] == "sent"
    assert (tmp_path / "deliveries" / "2026-12-17-manual.json").is_file()
    assert not (tmp_path / "deliveries" / "2026-12-17.json").exists()

    second, code2 = am.run_monitor(
        window=noon_win,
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
    assert (tmp_path / "deliveries" / "2026-12-17.json").is_file()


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


def test_grafana_client_parses_frames_and_rejects_errors():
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

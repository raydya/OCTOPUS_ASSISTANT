import json
import time
from subprocess import CompletedProcess

import httpx
import pytest

from scripts import sre_alert_monitor as sm


def _make_bot_msg(
    *,
    message_id: str,
    position: int,
    content: str,
    msg_type: str = "interactive",
    sender_id: str = sm.DEFAULT_ALERT_BOT_APP_ID,
    sender_name: str = sm.DEFAULT_ALERT_BOT_NAME,
    sender_type: str = "app",
    deleted: bool = False,
) -> dict:
    return {
        "chat_id": sm.DEFAULT_CHAT_ID,
        "message_id": message_id,
        "message_position": str(position),
        "msg_type": msg_type,
        "create_time": "2026-12-18 13:50",
        "update_time": "2026-12-18 13:53",
        "deleted": deleted,
        "thread_id": f"omt_{position}",
        "message_app_link": f"https://applink.feishu.cn/client/thread/open?pos={position}",
        "sender": {
            "id": sender_id,
            "name": sender_name,
            "sender_type": sender_type,
        },
        "content": content,
    }


MYSQL_ALERT_CARD = """<card title="MySQL 硬盘占用超过90%-Critical">
「pro」
MySQL

**mysql-cn-east-2-9966f51514104041.rds.jdcloud.com**
实例名称

**prod_logistics_ro1**
时间

**2026-12-18 02:47:50**
编号

1bc3ccb4d2dd7807-1797533270
负责团队

**平台研发-运营仓储,数据运维**
相关应用

**logistics-service**
等级

**Critical**
---
prod_logistics_ro1 硬盘占用超过90%
---
[详情](https://crane.aihuishou.com/dev/alert/86332) [一键拉群](confirm:"确定")
---
**2026-12-18 02:47:50      触发**
**2026-12-18 06:45:50      恢复**
</card>"""


REDIS_MULTI_APP_CARD = """<card title="Redis 网络带宽将达到极限-Critical">
「pro」
Redis

**redis-demo.jdcloud.com**
实例名称

**prod_opt-foundation**
时间

**2026-12-17 22:33:50**
编号

ba705674155e966f-1797518030
负责团队

**平台研发-商品质检,数据运维**
相关应用

**opt-foundation-service,opt-foundation-write-service**
等级

**Critical**
---
prod_opt-foundation redis网络带宽将达到极限
---
[详情](https://crane.aihuishou.com/dev/alert/86289)
---
**2026-12-17 22:33:50      触发**
</card>"""


POD_RETRIGGER_CARD = """<card title="应用 Pod 就绪数量不足预期">
「pro」 「重复告警」
服务

**content-audit-service**
****
时间

**2026-12-17 22:44:20**
编号

322fa5e169ed73e2-1797518660
负责团队

**平台研发-风控组**
相关应用

**content-audit-service**
等级

**Critical**
---
应用 content-audit-service Pod 就绪数量不足预期，当前 1 个就绪，期望 2 个。
---
[详情](https://crane.aihuishou.com/dev/alert/86309)
---
2026-12-17 22:07:00      触发
2026-12-17 22:40:30      恢复
**2026-12-17 22:44:20      触发**
</card>"""


XXL_FALLBACK_CARD = """<card title="生产XXL-JOB应用执行失败占比过高">
「pro」
服务

**c2b-foundation-task**
执行失败占比（最近30min）

**75.42%**
时间

**2026-12-17 15:55:00**
编号

18fd58d08edd5303-1797494100
负责团队

****
相关应用

****
等级

**Warning**
---
应用 c2b-foundation-task 最近30min内任务执行失败占比过高
---
[详情](https://crane.aihuishou.com/dev/alert/86256)
---
**2026-12-17 15:55:00      触发**
</card>"""


NON_OWNED_CARD = """<card title="应用错误请求速率[每秒错误数]过高">
「pro」
服务

**dubai-gateway**
错误速率

**4.73**
时间

**2026-12-18 13:50:50**
编号

64749ad02026b58b-1797573050
负责团队

**应用_官网**
相关应用

**dubai-gateway**
等级

**Critical**
---
应用 dubai-gateway 错误请求速率过高
---
[详情](https://crane.aihuishou.com/dev/alert/86368)
---
**2026-12-18 13:50:50      触发**
</card>"""


FEEDBACK_REMINDER_CARD = """<card title="Fatal告警反馈提醒">
团队：**SRE**，存在以下 **1** 条告警尚未提交反馈，请及时处理：
[86269](https://crane.aihuishou.com/dev/alert/86269)
</card>"""


class FakeReader:
    def __init__(self, pages=None, *, error=None):
        self.chat_id = sm.DEFAULT_CHAT_ID
        self.pages = pages or [[]]
        self.error = error
        self.calls = []

    def list_messages(self, *, page_size=50, page_token=None):
        self.calls.append((page_size, page_token))
        if self.error:
            raise sm.PollError(self.error)
        idx = int(page_token) if page_token is not None else 0
        batch = self.pages[idx] if idx < len(self.pages) else []
        has_more = idx + 1 < len(self.pages)
        next_token = str(idx + 1) if has_more else None
        return batch, next_token, has_more

    def fetch_new_messages(self, *, after_position, seen_message_ids, page_size=50, max_pages=5):
        return sm.LarkGroupReader.fetch_new_messages(
            self,
            after_position=after_position,
            seen_message_ids=seen_message_ids,
            page_size=page_size,
            max_pages=max_pages,
        )


class FakeOwnership:
    def __init__(self, owned=None, *, error=None):
        self.owned = owned or {}
        self.error = error
        self.calls = []

    @property
    def cached_count(self):
        return len(self.owned)

    def ensure_loaded(self, *, force=False):
        if self.error:
            raise sm.OwnershipError(self.error)
        return sm.OwnedAppsSnapshot(apps=self.owned, refreshed_at=time.time(), source="fake")

    def match_owned_apps(self, candidate_apps):
        self.calls.append(list(candidate_apps))
        if self.error:
            raise sm.OwnershipError(self.error)
        return [self.owned[app] for app in candidate_apps if app in self.owned]


class FakeDiagnoser:
    def __init__(self, result: sm.DiagnosisResult):
        self.result = result
        self.calls = []

    def analyze(self, alert, matched_apps, local_repos, *, preflight_statuses=None, fast_context_markdown=None):
        self.calls.append((alert.alert_code, [m["name"] for m in matched_apps], local_repos, preflight_statuses, fast_context_markdown))
        return self.result


class FakeProber:
    def __init__(self, statuses: list[sm.ToolStatus]):
        self.statuses = statuses
        self.calls = 0

    def probe_all(self) -> list[sm.ToolStatus]:
        self.calls += 1
        return list(self.statuses)


class FakeNotifier:
    def __init__(self, *, errors=None):
        self.recipient_open_id = sm.DEFAULT_RECIPIENT_OPEN_ID
        self.errors = list(errors or [])
        self.calls = []

    def send_markdown(self, markdown, *, idempotency_key, dry_run=False):
        self.calls.append({"markdown": markdown, "idempotency_key": idempotency_key, "dry_run": dry_run})
        if self.errors:
            exc = self.errors.pop(0)
            if exc is not None:
                raise exc
        return {
            "ok": True,
            "dry_run": dry_run,
            "identity": "bot",
            "message_id": None if dry_run else f"om_sent_{len(self.calls)}",
            "chat_id": "oc_p2p",
            "create_time": "1797575000",
        }


def test_parse_alert_card_handles_mysql_redis_retrigger_and_fallback():
    mysql = sm.parse_alert_card(_make_bot_msg(message_id="om_1", position=101, content=MYSQL_ALERT_CARD))
    assert mysql is not None
    assert mysql.title == "MySQL 硬盘占用超过90%-Critical"
    assert mysql.alert_code == "1bc3ccb4d2dd7807-1797533270"
    assert mysql.related_apps == ["logistics-service"]
    assert mysql.candidate_apps == ["logistics-service"]
    assert mysql.app_source == "related_apps"
    assert mysql.resource_type == "MySQL"
    assert mysql.instance_name == "prod_logistics_ro1"
    assert mysql.teams == ["平台研发-运营仓储", "数据运维"]
    assert mysql.detail_url == "https://crane.aihuishou.com/dev/alert/86332"
    assert mysql.is_recovered is True

    redis = sm.parse_alert_card(_make_bot_msg(message_id="om_2", position=102, content=REDIS_MULTI_APP_CARD))
    assert redis is not None
    assert redis.related_apps == ["opt-foundation-service", "opt-foundation-write-service"]
    assert redis.is_recovered is False

    retrigger = sm.parse_alert_card(_make_bot_msg(message_id="om_3", position=103, content=POD_RETRIGGER_CARD))
    assert retrigger is not None
    assert retrigger.is_duplicate_tag is True
    assert retrigger.related_apps == ["content-audit-service"]
    assert retrigger.is_recovered is False  # Latest timeline event is 触发

    xxl = sm.parse_alert_card(_make_bot_msg(message_id="om_4", position=104, content=XXL_FALLBACK_CARD))
    assert xxl is not None
    assert xxl.related_apps == []
    assert xxl.service_name == "c2b-foundation-task"
    assert xxl.candidate_apps == ["c2b-foundation-task"]
    assert xxl.app_source == "service_fallback"
    assert xxl.metric_label == "执行失败占比（最近30min）"
    assert xxl.metric_value == "75.42%"


def test_parse_alert_card_ignores_chat_reminders_other_bots_and_deleted():
    assert sm.parse_alert_card(_make_bot_msg(message_id="om_r", position=1, content=FEEDBACK_REMINDER_CARD)) is None
    assert (
        sm.parse_alert_card(
            _make_bot_msg(
                message_id="om_c",
                position=2,
                content="大家看下这个告警",
                msg_type="text",
                sender_id="ou_human",
                sender_name="陈旺",
                sender_type="user",
            )
        )
        is None
    )
    assert (
        sm.parse_alert_card(
            _make_bot_msg(
                message_id="om_b",
                position=3,
                content=MYSQL_ALERT_CARD,
                sender_id="cli_other",
                sender_name="伊舞时",
            )
        )
        is None
    )
    assert (
        sm.parse_alert_card(
            _make_bot_msg(message_id="om_d", position=4, content=MYSQL_ALERT_CARD, deleted=True)
        )
        is None
    )


def test_cockpit_ownership_resolver_caches_rejects_message_dict_and_refreshes_on_miss(tmp_path, monkeypatch):
    cache_path = tmp_path / "owned.json"
    responses = [
        CompletedProcess(
            ["cockpit"],
            0,
            stdout=json.dumps([{"Name": "logistics-service", "Team": "平台研发-运营仓储", "Type": "service", "Maintainers": "张磊"}]),
            stderr="",
        ),
        CompletedProcess(
            ["cockpit"],
            0,
            stdout=json.dumps({"message": "token expired"}),
            stderr="",
        ),
        CompletedProcess(
            ["cockpit"],
            0,
            stdout=json.dumps(
                [
                    {"Name": "logistics-service", "Team": "平台研发-运营仓储", "Type": "service", "Maintainers": "张磊"},
                    {"Name": "new-app-service", "Team": "平台研发-银河", "Type": "service", "Maintainers": "张磊"},
                ]
            ),
            stderr="",
        ),
    ]
    monkeypatch.setattr(sm.subprocess, "run", lambda *a, **kw: responses.pop(0))

    resolver = sm.CockpitOwnershipResolver(
        cockpit_binary="/opt/homebrew/bin/cockpit",
        cache_path=cache_path,
        ttl_seconds=1800,
        miss_refresh_min_age_seconds=60,
    )
    hits = resolver.match_owned_apps(["logistics-service", "dubai-gateway"])
    assert [h["name"] for h in hits] == ["logistics-service"]
    assert cache_path.is_file()

    # Force refresh gets {"message": ...} error -> falls back to existing cache cleanly.
    snapshot = resolver.ensure_loaded(force=True)
    assert "logistics-service" in snapshot.apps

    # Age cache beyond miss_refresh_min_age_seconds -> refreshes and discovers new-app-service.
    resolver._snapshot.refreshed_at = time.time() - 120
    hits2 = resolver.match_owned_apps(["new-app-service"])
    assert [h["name"] for h in hits2] == ["new-app-service"]


def test_cockpit_ownership_resolver_raises_without_cache(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sm.subprocess,
        "run",
        lambda *a, **kw: CompletedProcess(["cockpit"], 0, stdout=json.dumps({"message": "unauthorized"}), stderr=""),
    )
    resolver = sm.CockpitOwnershipResolver(cache_path=tmp_path / "missing.json")
    with pytest.raises(sm.OwnershipError, match="认证或权限异常") as exc_info:
        resolver.match_owned_apps(["logistics-service"])
    assert exc_info.value.kind == "auth"


def test_find_local_repos(tmp_path):
    (tmp_path / "logistics-service").mkdir()
    (tmp_path / "opt-foundation").mkdir()
    (tmp_path / "opt-warehouse").mkdir()
    repos = sm.find_local_repos(
        ["logistics-service", "opt-foundation-service", "warehouse-service", "missing-app"],
        rere_dir=tmp_path,
    )
    assert repos == {
        "logistics-service": str(tmp_path / "logistics-service"),
        "opt-foundation-service": str(tmp_path / "opt-foundation"),
        "warehouse-service": str(tmp_path / "opt-warehouse"),
    }


def test_monitor_cold_start_initializes_watermark_without_analyzing_history(tmp_path):
    history = [
        _make_bot_msg(message_id="om_10", position=500, content=MYSQL_ALERT_CARD),
        _make_bot_msg(message_id="om_9", position=499, content=REDIS_MULTI_APP_CARD),
    ]
    reader = FakeReader(pages=[history])
    ownership = FakeOwnership({"logistics-service": {"name": "logistics-service", "team": "平台研发-运营仓储"}})
    diagnoser = FakeDiagnoser(sm.DiagnosisResult(ok=True, markdown="### 1. 现象\nOK"))
    notifier = FakeNotifier()

    monitor = sm.SreAlertMonitor(
        reader=reader,
        ownership=ownership,
        diagnoser=diagnoser,
        notifier=notifier,
        state_file=tmp_path / "state.json",
        archive_dir=tmp_path / "archive",
        rere_dir=tmp_path,
    )
    first = monitor.poll_once()
    assert first["action"] == "initialized"
    assert first["last_message_position"] == 500
    assert not diagnoser.calls
    assert not notifier.calls


def test_monitor_steady_state_filters_analyzes_archives_dedups_and_retries_send(tmp_path, monkeypatch):
    monkeypatch.setattr(sm.time, "sleep", lambda _s: None)
    state_file = tmp_path / "state.json"
    archive_dir = tmp_path / "archive"
    sm.save_state(
        {
            "initialized": True,
            "last_message_position": 500,
            "last_message_id": "om_500",
            "processed_messages": {},
            "processed_alert_codes": {},
        },
        state_file,
    )

    page = [
        # Descending order as returned by lark-cli --order desc
        _make_bot_msg(message_id="om_504", position=504, content=MYSQL_ALERT_CARD),
        _make_bot_msg(message_id="om_503", position=503, content=NON_OWNED_CARD),
        _make_bot_msg(message_id="om_502", position=502, content=FEEDBACK_REMINDER_CARD),
        _make_bot_msg(
            message_id="om_501",
            position=501,
            content="收到，我看一下",
            msg_type="text",
            sender_id="ou_1",
            sender_name="同事",
            sender_type="user",
        ),
        _make_bot_msg(message_id="om_500", position=500, content=REDIS_MULTI_APP_CARD),
    ]
    reader = FakeReader(pages=[page])
    ownership = FakeOwnership({"logistics-service": {"name": "logistics-service", "team": "平台研发-运营仓储", "type": "service", "maintainers": "张磊"}})
    diagnoser = FakeDiagnoser(
        sm.DiagnosisResult(
            ok=True,
            markdown="### 1. 现象与影响评估\n磁盘 90%\n### 2. 异常链路\nDDL 重放\n### 3. 根因分析\n表重建\n### 4. 现阶段最快止血方案\n扩容/切流\n### 5. 关键核验证据\n- 指标90%",
            conversation_id="conv-123",
            duration_seconds=12.5,
            num_turns=4,
        )
    )
    # First send attempt fails (non-uncertain), second succeeds with same idempotency key.
    notifier = FakeNotifier(errors=[sm.DeliveryError("transient network", uncertain=False), None])

    monitor = sm.SreAlertMonitor(
        reader=reader,
        ownership=ownership,
        diagnoser=diagnoser,
        notifier=notifier,
        state_file=state_file,
        archive_dir=archive_dir,
        rere_dir=tmp_path,
    )
    summary = monitor.poll_once()
    assert summary["action"] == "polled"
    assert summary["fetched"] == 4
    assert summary["ignored_non_alert"] == 2
    assert summary["skipped_not_owned"] == 1
    assert summary["analyzed"] == 1
    assert len(diagnoser.calls) == 1
    assert len(notifier.calls) == 2
    assert notifier.calls[0]["idempotency_key"] == notifier.calls[1]["idempotency_key"]
    assert "**现象**" in notifier.calls[1]["markdown"]
    assert "**根因**" in notifier.calls[1]["markdown"]
    assert "**现阶段最快止血方案**" in notifier.calls[1]["markdown"]  # no wiki_publisher in this test -> fallback includes mitigation
    assert "conv-123" in notifier.calls[1]["markdown"]

    res = summary["results"][0]
    assert res["delivery_status"] == "sent"
    assert (tmp_path / "archive").exists()
    assert (sm.Path(res["archive_md"])).is_file()
    assert (sm.Path(res["archive_json"])).is_file()

    # Watermark advanced to 504; second poll sees no new messages.
    saved = sm.load_state(state_file)
    assert saved["last_message_position"] == 504
    assert "om_504" in saved["processed_messages"]
    assert monitor.poll_once()["fetched"] == 0


def test_monitor_preserves_watermark_when_ownership_fails_and_degrades_when_agy_fails(tmp_path):
    state_file = tmp_path / "state.json"
    sm.save_state({"initialized": True, "last_message_position": 100}, state_file)
    page = [_make_bot_msg(message_id="om_101", position=101, content=REDIS_MULTI_APP_CARD)]

    # 1. Ownership failure must NOT advance watermark past om_101 AND must notify user
    err_notifier = FakeNotifier()
    monitor_err = sm.SreAlertMonitor(
        reader=FakeReader(pages=[page]),
        ownership=FakeOwnership(error="cockpit unreachable"),
        diagnoser=FakeDiagnoser(sm.DiagnosisResult(ok=True, markdown="ok")),
        notifier=err_notifier,
        state_file=state_file,
        archive_dir=tmp_path / "archive",
        rere_dir=tmp_path,
        ownership_alert_cooldown_seconds=1800,
    )
    out = monitor_err.poll_once()
    assert out["action"] == "ownership_failed"
    assert sm.load_state(state_file)["last_message_position"] == 100
    assert len(err_notifier.calls) == 1
    assert "Cockpit 无法校验应用归属" in err_notifier.calls[0]["markdown"]
    # Second poll within cooldown does not spam repeated reminders
    monitor_err.poll_once()
    assert len(err_notifier.calls) == 1

    # 2. Once ownership recovers, even if agy fails, fallback DM is still sent and archived
    notifier = FakeNotifier()
    monitor_ok = sm.SreAlertMonitor(
        reader=FakeReader(pages=[page]),
        ownership=FakeOwnership({"opt-foundation-service": {"name": "opt-foundation-service", "team": "平台研发-商品质检"}}),
        diagnoser=FakeDiagnoser(sm.DiagnosisResult(ok=False, markdown="", error="自动深度诊断超时（超过 360 秒）")),
        notifier=notifier,
        state_file=state_file,
        archive_dir=tmp_path / "archive",
        rere_dir=tmp_path,
    )
    out2 = monitor_ok.poll_once()
    assert out2["analyzed"] == 1
    assert out2["results"][0]["diagnosis_ok"] is False
    assert out2["results"][0]["delivery_status"] == "sent"
    assert "自动深度诊断降级提醒" in notifier.calls[0]["markdown"]
    assert "自动深度诊断超时" in notifier.calls[0]["markdown"]
    assert sm.load_state(state_file)["last_message_position"] == 101


def test_monitor_notifies_after_consecutive_poll_failures(tmp_path):
    state_file = tmp_path / "state.json"
    sm.save_state({"initialized": True, "last_message_position": 10}, state_file)
    notifier = FakeNotifier()
    monitor = sm.SreAlertMonitor(
        reader=FakeReader(error="user token expired"),
        ownership=FakeOwnership(),
        diagnoser=None,
        notifier=notifier,
        state_file=state_file,
        archive_dir=tmp_path / "archive",
        failure_alert_threshold=3,
        failure_alert_cooldown_seconds=3600,
    )
    for _ in range(4):
        monitor.poll_once()
    # Alert sent once at threshold=3, suppressed by cooldown on 4th failure.
    assert len(notifier.calls) == 1
    assert "SRE 告警监听异常提醒" in notifier.calls[0]["markdown"]


def test_replay_does_not_mutate_live_watermark(tmp_path):
    state_file = tmp_path / "state.json"
    sm.save_state({"initialized": True, "last_message_position": 999}, state_file)
    reader = FakeReader(
        pages=[
            [
                _make_bot_msg(message_id="om_999", position=999, content=NON_OWNED_CARD),
                _make_bot_msg(message_id="om_998", position=998, content=MYSQL_ALERT_CARD),
            ]
        ]
    )
    notifier = FakeNotifier()
    monitor = sm.SreAlertMonitor(
        reader=reader,
        ownership=FakeOwnership({"logistics-service": {"name": "logistics-service", "team": "平台研发-运营仓储"}}),
        diagnoser=FakeDiagnoser(sm.DiagnosisResult(ok=True, markdown="### 1. 现象\nOK")),
        notifier=notifier,
        state_file=state_file,
        archive_dir=tmp_path / "archive",
        rere_dir=tmp_path,
        dry_run=True,
    )
    out = monitor.replay_alert(latest_owned=True)
    assert out["action"] == "replayed"
    assert out["message_id"] == "om_998"
    assert out["delivery_status"] == "dry_run"
    assert notifier.calls[0]["dry_run"] is True
    assert sm.load_state(state_file)["last_message_position"] == 999


def test_agy_diagnosis_runner_passes_prompt_after_flags_and_parses_json(tmp_path, monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["cwd"] = kwargs.get("cwd")
        return CompletedProcess(
            cmd,
            0,
            stdout=json.dumps(
                {
                    "conversation_id": "conv-abc",
                    "status": "SUCCESS",
                    "response": "### 1. 现象\n一切已查清",
                    "duration_seconds": 18.4,
                    "num_turns": 5,
                }
            ),
            stderr="",
        )

    monkeypatch.setattr(sm.subprocess, "run", fake_run)
    alert = sm.parse_alert_card(_make_bot_msg(message_id="om_1", position=1, content=MYSQL_ALERT_CARD))
    assert alert is not None
    runner = sm.AgyDiagnosisRunner(agy_binary="/Users/zhanglei/.local/bin/agy", rere_dir=tmp_path, effort="high", timeout_seconds=120)
    res = runner.analyze(alert, [{"name": "logistics-service", "team": "平台研发-运营仓储"}], {})

    assert res.ok is True
    assert res.conversation_id == "conv-abc"
    assert res.duration_seconds == 18.4
    assert res.num_turns == 5
    assert captured["cmd"][-2] == "-p"
    assert "--disable-slash-commands" in captured["cmd"]
    assert captured["cwd"] == str(tmp_path)


def test_lark_notifier_redacts_secrets_and_checks_ok(monkeypatch):
    monkeypatch.setattr(
        sm.subprocess,
        "run",
        lambda *a, **kw: CompletedProcess(
            ["lark-cli"],
            1,
            stdout="",
            stderr="request failed Authorization: Bearer secret_abc123",
        ),
    )
    notifier = sm.LarkNotifier(lark_cli_binary="/usr/local/bin/lark-cli")
    with pytest.raises(sm.DeliveryError) as exc_info:
        notifier.send_markdown("hello", idempotency_key="sre-test-1")
    assert "secret_abc123" not in str(exc_info.value)
    assert "<redacted>" in str(exc_info.value)


def test_tool_health_prober_detects_broken_and_healthy_tools(tmp_path, monkeypatch):
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "grafana": {
                        "env": {
                            "GRAFANA_URL": "https://grafana.example.com",
                            "GRAFANA_SERVICE_ACCOUNT_TOKEN": "glsa_secret_token",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    agy_bin = tmp_path / "agy"
    agy_bin.touch()
    agy_bin.chmod(0o700)
    rere_dir = tmp_path / "rere"
    rere_dir.mkdir()

    def fake_run(cmd, **kwargs):
        exe = cmd[0]
        if "cockpit" in exe:
            return CompletedProcess(cmd, 0, stdout=json.dumps([{"Slug": "prod-jd-cloud"}]), stderr="")
        if "ve" in exe:
            return CompletedProcess(cmd, 0, stdout=json.dumps({"data": {"Analysis": True}}), stderr="")
        if "aliyun" in exe:
            assert "--page-number" in cmd
            assert cmd[cmd.index("--page-number") + 1] == "1"
            return CompletedProcess(
                cmd,
                2,
                stdout="",
                stderr=json.dumps({"error_code": "invalid_grant", "message": "failed to refresh token: invalid_grant"}),
            )
        if "glab" in exe:
            return CompletedProcess(cmd, 1, stdout="", stderr="token expired for code.aihuishou.com")
        raise AssertionError(f"unexpected command: {cmd}")

    monkeypatch.setattr(sm.subprocess, "run", fake_run)
    transport = httpx.MockTransport(lambda req: httpx.Response(401, json={"message": "invalid api key"}))
    with httpx.Client(transport=transport) as http_client:
        prober = sm.ToolHealthProber(
            cockpit_binary="/opt/homebrew/bin/cockpit",
            ve_binary="/nvm/bin/ve",
            aliyun_binary="/opt/homebrew/bin/aliyun",
            glab_binary="/opt/homebrew/bin/glab",
            agy_binary=str(agy_bin),
            rere_dir=rere_dir,
            mcp_config_path=mcp_cfg,
            http_client=http_client,
        )
        statuses = {s.tool: s for s in prober.probe_all()}

    assert statuses["Cockpit (Crane)"].ok is True
    assert statuses["TLS 日志 (ve volclog)"].ok is True
    assert statuses["深度诊断引擎 (agy)"].ok is True
    assert statuses["本地业务源码 (~/Projects/rere)"].ok is True
    assert statuses["Grafana (指标与网关日志)"].ok is False
    assert "401" in (statuses["Grafana (指标与网关日志)"].reason or "")
    assert "glsa_secret_token" not in (statuses["Grafana (指标与网关日志)"].reason or "")
    assert statuses["阿里云 DMS (aliyun)"].ok is False
    assert "invalid_grant" in (statuses["阿里云 DMS (aliyun)"].reason or "")
    assert statuses["GitLab (glab / code.aihuishou.com)"].ok is False


def test_extract_runtime_tool_issues_and_top_banner_rendering(tmp_path):
    raw_md = (
        "### 1. 现象与影响评估\n错误率上升\n\n"
        '<!-- TOOL_ISSUES_JSON: [{"tool": "Apollo 配置中心", "tier": "optional", "reason": "缺少登录 Cookie 无法查询配置", "fix": "如需核对配置请提供只读凭据"}] -->\n'
    )
    cleaned, runtime_issues = sm.extract_runtime_tool_issues(raw_md)
    assert "TOOL_ISSUES_JSON" not in cleaned
    assert len(runtime_issues) == 1
    assert runtime_issues[0].tool == "Apollo 配置中心"
    assert runtime_issues[0].source == "runtime"

    state_file = tmp_path / "state.json"
    sm.save_state({"initialized": True, "last_message_position": 200}, state_file)
    page = [_make_bot_msg(message_id="om_201", position=201, content=MYSQL_ALERT_CARD)]
    prober = FakeProber(
        [
            sm.ToolStatus("Cockpit (Crane)", True, "core"),
            sm.ToolStatus("TLS 日志 (ve volclog)", False, "core", "凭证失效 (401)", "重新核验 ve 凭证"),
            sm.ToolStatus("阿里云 DMS (aliyun)", False, "optional", "company-cli-user 已过期 (invalid_grant)", "重新登录 company-cli-user"),
        ]
    )
    notifier = FakeNotifier()
    diagnoser = FakeDiagnoser(
        sm.DiagnosisResult(
            ok=True,
            markdown=cleaned,
            conversation_id="conv-tool-warn",
            duration_seconds=8.0,
            runtime_tool_issues=runtime_issues,
        )
    )
    monitor = sm.SreAlertMonitor(
        reader=FakeReader(pages=[page]),
        ownership=FakeOwnership({"logistics-service": {"name": "logistics-service", "team": "平台研发-运营仓储"}}),
        diagnoser=diagnoser,
        notifier=notifier,
        prober=prober,
        state_file=state_file,
        archive_dir=tmp_path / "archive",
        rere_dir=tmp_path,
    )
    summary = monitor.poll_once()
    assert summary["analyzed"] == 1
    assert prober.calls == 1
    assert len(diagnoser.calls[0][3]) == 3  # preflight statuses passed to diagnoser

    dm = notifier.calls[0]["markdown"]
    assert "3 项工具不可用" in dm
    assert "【工具不可用提醒】" in dm
    assert dm.index("【工具不可用提醒】") < dm.index("**现象**")
    assert "[核心] TLS 日志 (ve volclog)" in dm
    assert "[按需] 阿里云 DMS (aliyun)" in dm
    assert "[按需] Apollo 配置中心" in dm
    assert "TOOL_ISSUES_JSON" not in dm

    saved = sm.load_state(state_file)
    assert len(saved["last_tool_issues"]) == 3
    archive_json = json.loads(sm.Path(summary["results"][0]["archive_json"]).read_text(encoding="utf-8"))
    assert len(archive_json["tool_issues"]) == 3


def test_merge_tool_issues_deduplicates_preflight_and_runtime_aliases():
    merged = sm.merge_tool_issues(
        [sm.ToolStatus("阿里云 DMS (aliyun)", False, "optional", "登录态过期", "重新登录", source="preflight")],
        [sm.ToolStatus("aliyun-dms", False, "core", "登录态过期，无法只读查库核对表空间明细", "刷新凭证", source="runtime")],
    )
    assert len(merged) == 1
    assert merged[0].tool == "阿里云 DMS (aliyun)"
    assert merged[0].tier == "core"
    assert "表空间明细" in (merged[0].reason or "")
    assert merged[0].source == "preflight+runtime"


def test_wiki_helpers_normalize_title_and_sanitize_markdown():
    assert sm.normalize_wiki_node_token("https://atrenew.feishu.cn/wiki/FFOTwSKGOi1X6ckl4qmctojrnFe?from=1") == "FFOTwSKGOi1X6ckl4qmctojrnFe"
    assert sm.normalize_wiki_node_token("FFOTwSKGOi1X6ckl4qmctojrnFe") == "FFOTwSKGOi1X6ckl4qmctojrnFe"
    with pytest.raises(ValueError):
        sm.normalize_wiki_node_token("bad")

    mysql = sm.parse_alert_card(_make_bot_msg(message_id="om_1", position=1, content=MYSQL_ALERT_CARD))
    assert mysql is not None
    assert sm.build_wiki_doc_title(mysql, [{"name": "logistics-service"}]) == "2026-12-18 logistics-service MySQL 硬盘占用超过90%-Critical"

    redis = sm.parse_alert_card(_make_bot_msg(message_id="om_2", position=2, content=REDIS_MULTI_APP_CARD))
    assert redis is not None
    assert (
        sm.build_wiki_doc_title(
            redis,
            [{"name": "opt-foundation-service"}, {"name": "opt-foundation-write-service"}],
        )
        == "2026-12-17 opt-foundation-service,opt-foundation-write-service Redis 网络带宽将达到极限-Critical"
    )
    assert (
        sm.build_wiki_doc_title(
            redis,
            [{"name": "a"}, {"name": "b"}, {"name": "c"}],
        )
        == "2026-12-17 a,b等3个应用 Redis 网络带宽将达到极限-Critical"
    )

    raw_md = (
        "源码见 [SFHztFacade.java](file:///Users/zhanglei/Projects/rere/opt-logistics/SFHztFacade.java#L45) "
        "与 <tag> 和 `<inline>`\n```text\n<keep_raw>\n```"
    )
    sanitized = sm.sanitize_markdown_for_feishu_doc(raw_md)
    assert "file://" not in sanitized
    assert "`SFHztFacade.java`" in sanitized
    assert r"\<tag>" in sanitized
    assert "`<inline>`" in sanitized
    assert "<keep_raw>" in sanitized


def test_feishu_wiki_publisher_creates_year_and_reuses_existing(monkeypatch):
    alert = sm.parse_alert_card(_make_bot_msg(message_id="om_1", position=1, content=MYSQL_ALERT_CARD))
    assert alert is not None
    diagnosis = sm.DiagnosisResult(ok=True, markdown="### 1. 现象与影响评估\n已恢复")

    # Scenario 1: year node does not exist -> creates "2026", creates doc, resolves /wiki/ URL.
    commands: list[list[str]] = []
    responses = [
        {"ok": True, "data": {"space_id": "7127468614953009154", "node_token": "FFOTwSKGOi1X6ckl4qmctojrnFe"}},
        {"ok": True, "data": {"nodes": [], "has_more": False}},
        {"ok": True, "data": {"node_token": "YEAR_2026_NODE", "title": "2026"}},
        {
            "ok": True,
            "data": {
                "document": {"document_id": "doxcnReport1", "url": "https://atrenew.feishu.cn/docx/doxcnReport1"},
                "warnings": [],
            },
        },
        {"ok": True, "data": {"node_token": "WIKI_REPORT_1", "space_id": "7127468614953009154"}},
    ]

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        return CompletedProcess(cmd, 0, stdout=json.dumps(responses.pop(0)), stderr="")

    monkeypatch.setattr(sm.subprocess, "run", fake_run)
    pub = sm.FeishuWikiPublisher(lark_cli_binary="/nvm/lark-cli", parent_node_token=sm.DEFAULT_WIKI_PARENT_URL)
    res1 = pub.publish_report(alert, [{"name": "logistics-service", "team": "平台研发-运营仓储"}], diagnosis)

    assert res1.ok is True
    assert res1.year == "2026"
    assert res1.year_created is True
    assert res1.year_node_token == "YEAR_2026_NODE"
    assert res1.url == "https://atrenew.feishu.cn/wiki/WIKI_REPORT_1"
    assert res1.title == "2026-12-18 logistics-service MySQL 硬盘占用超过90%-Critical"
    assert "+node-create" in commands[2]
    assert "--parent-token" in commands[3]
    assert commands[3][commands[3].index("--parent-token") + 1] == "YEAR_2026_NODE"

    # Scenario 2: year node already exists ("2026年") -> reuses it without +node-create!
    commands.clear()
    responses2 = [
        {"ok": True, "data": {"nodes": [{"title": "2026年", "node_token": "YEAR_2026_EXIST"}], "has_more": False}},
        {
            "ok": True,
            "data": {
                "document": {"document_id": "doxcnReport2", "url": "https://atrenew.feishu.cn/docx/doxcnReport2"},
                "warnings": [],
            },
        },
        {"ok": True, "data": {"node_token": "WIKI_REPORT_2", "space_id": "7127468614953009154"}},
    ]
    monkeypatch.setattr(
        sm.subprocess,
        "run",
        lambda cmd, **kw: (commands.append(cmd), CompletedProcess(cmd, 0, stdout=json.dumps(responses2.pop(0)), stderr=""))[1],
    )
    res2 = pub.publish_report(alert, [{"name": "logistics-service"}], diagnosis)
    assert res2.ok is True
    assert res2.year_created is False
    assert res2.year_node_token == "YEAR_2026_EXIST"
    assert not any("+node-create" in c for c in commands)


def test_monitor_includes_wiki_link_on_success_and_warns_on_wiki_failure(tmp_path):
    class FakeWikiPublisher:
        def __init__(self, result: sm.WikiDocResult):
            self.result = result
            self.calls = 0

        def publish_report(self, alert, matched_apps, diagnosis, *, tool_issues=None, dry_run=False):
            self.calls += 1
            return self.result

    state_file = tmp_path / "state.json"
    sm.save_state({"initialized": True, "last_message_position": 300}, state_file)
    page = [_make_bot_msg(message_id="om_301", position=301, content=MYSQL_ALERT_CARD)]

    full_md = (
        "### 1. 现象与影响评估\n"
        "- **核心结论**：已恢复，业务零受损。\n"
        "- **细节**：峰值 92%。\n"
        "  - 冗长子条目不应出现在精简私信中\n\n"
        "### 2. 异常链路\n"
        "```text\nA -> B -> C\n```\n\n"
        "### 3. 根因分析\n"
        "- **核心根因（置信度：高）**：大表 DDL 回放导致磁盘膨胀。\n\n"
        "### 4. 现阶段最快止血方案\n"
        "- 在线扩容云盘或摘除只读流量。\n\n"
        "### 5. 关键核验证据\n"
        "- 详细证据 12345\n"
    )

    # Success case -> DM is concise (only Phenomenon + Root Cause + clickable Wiki links; omits chain/mitigation/evidence)
    notifier_ok = FakeNotifier()
    pub_ok = FakeWikiPublisher(
        sm.WikiDocResult(
            ok=True,
            title="2026-12-18 logistics-service MySQL 硬盘占用超过90%-Critical",
            year="2026",
            url="https://atrenew.feishu.cn/wiki/WIKI_OK_1",
            document_id="doxcn1",
            node_token="WIKI_OK_1",
            year_node_token="YEAR_2026",
        )
    )
    mon_ok = sm.SreAlertMonitor(
        reader=FakeReader(pages=[page]),
        ownership=FakeOwnership({"logistics-service": {"name": "logistics-service", "team": "平台研发-运营仓储"}}),
        diagnoser=FakeDiagnoser(sm.DiagnosisResult(ok=True, markdown=full_md)),
        notifier=notifier_ok,
        wiki_publisher=pub_ok,
        state_file=state_file,
        archive_dir=tmp_path / "archive1",
        rere_dir=tmp_path,
    )
    out_ok = mon_ok.poll_once()
    assert out_ok["analyzed"] == 1
    assert pub_ok.calls == 1
    dm_ok = notifier_ok.calls[0]["markdown"]
    assert "https://atrenew.feishu.cn/wiki/WIKI_OK_1" in dm_ok
    assert "**现象**" in dm_ok
    assert "**根因**" in dm_ok
    assert "大表 DDL 回放" in dm_ok
    assert "冗长子条目不应出现在精简私信中" not in dm_ok
    assert "A -> B -> C" not in dm_ok
    assert "在线扩容云盘" not in dm_ok
    assert "详细证据 12345" not in dm_ok
    assert out_ok["results"][0]["wiki_doc"]["url"] == "https://atrenew.feishu.cn/wiki/WIKI_OK_1"

    # Failure case -> DM still sent, includes prominent tool warning for Wiki AND fallback mitigation!
    state_file2 = tmp_path / "state2.json"
    sm.save_state({"initialized": True, "last_message_position": 300}, state_file2)
    notifier_err = FakeNotifier()
    pub_err = FakeWikiPublisher(
        sm.WikiDocResult(
            ok=False,
            title="2026-12-18 logistics-service MySQL 硬盘占用超过90%-Critical",
            year="2026",
            error="飞书知识库操作失败（131006 权限不足）",
        )
    )
    mon_err = sm.SreAlertMonitor(
        reader=FakeReader(pages=[page]),
        ownership=FakeOwnership({"logistics-service": {"name": "logistics-service", "team": "平台研发-运营仓储"}}),
        diagnoser=FakeDiagnoser(sm.DiagnosisResult(ok=True, markdown=full_md)),
        notifier=notifier_err,
        wiki_publisher=pub_err,
        state_file=state_file2,
        archive_dir=tmp_path / "archive2",
        rere_dir=tmp_path,
    )
    out_err = mon_err.poll_once()
    assert out_err["analyzed"] == 1
    dm_err = notifier_err.calls[0]["markdown"]
    assert "【工具不可用提醒】" in dm_err
    assert "飞书知识库文档" in dm_err
    assert "131006" in dm_err
    assert "**现阶段最快止血方案**" in dm_err
    assert "在线扩容云盘" in dm_err


def test_fast_context_collector_and_prompt_cheat_sheet(tmp_path, monkeypatch):
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "grafana": {
                        "env": {
                            "GRAFANA_URL": "https://grafana.example.com",
                            "GRAFANA_SERVICE_ACCOUNT_TOKEN": "glsa_test_only",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    def fake_run(cmd, **kwargs):
        if "cockpit" in cmd[0]:
            if "workload" in cmd:
                return CompletedProcess(cmd, 0, stdout=json.dumps([{"Name": "logistics-service-v1", "Ready": "6/6", "Age": "10h"}]), stderr="")
            if "pod" in cmd:
                return CompletedProcess(cmd, 0, stdout=json.dumps([{"Name": "pod-1", "Status": "Running", "RestartCount": "0"}]), stderr="")
            if "release" in cmd:
                return CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(
                        [
                            {
                                "ID": "381398",
                                "Cluster": "prod-jd-cloud",
                                "Version": "v20261217",
                                "CommitID": "b8a6f5d7",
                                "DeployedAt": "2026-12-17 20:05:39",
                                "ReleaseStatus": "Succeeded",
                                "Name": "ITC-84217",
                            }
                        ]
                    ),
                    stderr="",
                )
        if "ve" in cmd[0]:
            return CompletedProcess(
                cmd,
                0,
                stdout=json.dumps(
                    {
                        "data": {
                            "AnalysisResult": {
                                "Data": [{"topic": "opt-logistics", "cnt": "2", "total": "100", "err5xx": "0", "snippet": "ReadTimeout"}]
                            }
                        }
                    }
                ),
                stderr="",
            )
        if cmd[0] == "git":
            return CompletedProcess(cmd, 0, stdout="b8a6f5d7 2026-12-17 李祥 Merge branch itc-84217\n", stderr="")
        return CompletedProcess(cmd, 0, stdout="[]", stderr="")

    monkeypatch.setattr(sm.subprocess, "run", fake_run)

    def prom_handler(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        if "database:disk:util" in q:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "result": [
                            {
                                "metric": {"alias": "prod_logistics_ro1"},
                                "values": [[1797530000, "63"], [1797542000, "92"], [1797552000, "57"]],
                            }
                        ]
                    },
                },
            )
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    alert = sm.parse_alert_card(_make_bot_msg(message_id="om_1", position=1, content=MYSQL_ALERT_CARD))
    assert alert is not None
    with httpx.Client(transport=httpx.MockTransport(prom_handler)) as http_client:
        collector = sm.FastContextCollector(
            cockpit_binary="/opt/homebrew/bin/cockpit",
            ve_binary="/nvm/bin/ve",
            mcp_config_path=mcp_cfg,
            http_client=http_client,
        )
        ctx_md, elapsed = collector.collect(
            alert,
            [{"name": "logistics-service", "team": "平台研发-运营仓储"}],
            {"logistics-service": str(tmp_path / "opt-logistics")},
        )

    assert elapsed >= 0
    assert "logistics-service-v1" in ctx_md
    assert "381398" in ctx_md
    assert "prod_logistics_ro1" in ctx_md
    assert "峰 92" in ctx_md
    assert "opt-logistics=2" in ctx_md
    assert "ReadTimeout" in ctx_md
    assert "b8a6f5d7" in ctx_md

    prompt = sm.build_diagnosis_prompt(
        alert,
        [{"name": "logistics-service", "team": "平台研发-运营仓储"}],
        {"logistics-service": str(tmp_path / "opt-logistics")},
        fast_context_markdown=ctx_md,
    )
    assert sm.PROMETHEUS_DATASOURCE_UID in prompt
    assert sm.CLOUDMONITOR_DATASOURCE_UID in prompt
    assert "禁止查询" in prompt and "EHpoVN5Ik" in prompt
    assert sm.TIDB_PROMETHEUS_DATASOURCE_UID in prompt
    assert sm._format_tls_counts(None) == "查询失败/超时"
    assert sm._format_tls_access(None) == "查询失败/超时"
    assert "不要再调" in prompt
    assert "已预采的一手线上快照" in prompt
    assert "logistics-service-v1" in prompt
    for expected_metric in (
        "traces_span_metrics_events_total",
        "hikaricp_connections_",
        "tomcat_threads_",
        "feign_client_",
        "redis:proxy:",
        "database:long_transaction:",
        "ob_sysstat",
        "es:node:",
        "mongo:instance:",
        "kafka:normalized:",
        "AliyunRocketmq_",
        "app_xxl_job_",
    ):
        assert expected_metric in prompt


def test_fast_context_collector_routes_redis_mq_error_and_middleware_metrics(tmp_path, monkeypatch):
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "grafana": {
                        "env": {
                            "GRAFANA_URL": "https://grafana.example.com",
                            "GRAFANA_SERVICE_ACCOUNT_TOKEN": "glsa_test_only",
                        }
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(sm.subprocess, "run", lambda cmd, **kw: CompletedProcess(cmd, 0, stdout="[]", stderr=""))

    seen_requests: list[tuple[str, str]] = []

    def prom_handler(req: httpx.Request) -> httpx.Response:
        q = req.url.params.get("query", "")
        seen_requests.append((req.url.path, q))
        if "redis:proxy:net_in" in q:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "result": [
                            {
                                "metric": {"alias": "prod_opt-foundation-service"},
                                "values": [[1797530000, "12.5"], [1797542000, "49.8"]],
                            }
                        ]
                    },
                },
            )
        if "AliyunRocketmq_ConsumerLagLatencyPerGidTopic" in q:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "result": [
                            {
                                "metric": {"groupId": "GID_pay_order", "topic": "topic_pay_order"},
                                "values": [[1797530000, "18.5"]],
                            }
                        ]
                    },
                },
            )
        if "traces_span_metrics_events_total" in q:
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {
                        "result": [
                            {
                                "metric": {
                                    "span_name": "POST /pay/order",
                                    "exception_type": "SQLTransientConnectionException",
                                    "url_full_path": "/pay/order",
                                },
                                "values": [[1797530000, "3.2"]],
                            }
                        ]
                    },
                },
            )
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    # 1. Redis bandwidth alert -> collects redis:proxy:net_in/out + primary app JVM/Hikari/Istio
    redis_alert = sm.parse_alert_card(_make_bot_msg(message_id="om_r1", position=1, content=REDIS_MULTI_APP_CARD))
    assert redis_alert is not None
    with httpx.Client(transport=httpx.MockTransport(prom_handler)) as http_client:
        collector = sm.FastContextCollector(mcp_config_path=mcp_cfg, http_client=http_client)
        ctx_redis, _ = collector.collect(redis_alert, [{"name": "opt-foundation-service"}], {})
    assert "Redis Proxy 入向带宽" in ctx_redis
    assert "49.8" in ctx_redis
    assert any("redis:proxy:net_out" in q for _, q in seen_requests)
    assert any("jvm_memory_used_bytes" in q for _, q in seen_requests)
    assert any("hikaricp_connections_active" in q for _, q in seen_requests)

    # 2. RocketMQ alert -> queries CloudMonitor datasource (0gMr-BdVk) with extracted GID_ filter
    seen_requests.clear()
    mq_card = (
        '<card title="生产MQ消费延迟时间过长">\n'
        "「pro」\n"
        "MQ\n\n"
        "**prod-mq**\n"
        "时间\n\n"
        "**2026-12-18 10:00:00**\n"
        "编号\n\n"
        "mq-001\n"
        "负责团队\n\n"
        "**平台研发-支付组**\n"
        "相关应用\n\n"
        "**pay-trade-service**\n"
        "等级\n\n"
        "**Critical**\n"
        "---\n"
        "消费组 GID_pay_order 延迟超过 15 分钟\n"
        "</card>"
    )
    mq_alert = sm.parse_alert_card(_make_bot_msg(message_id="om_mq1", position=2, content=mq_card))
    assert mq_alert is not None
    with httpx.Client(transport=httpx.MockTransport(prom_handler)) as http_client:
        collector = sm.FastContextCollector(mcp_config_path=mcp_cfg, http_client=http_client)
        ctx_mq, _ = collector.collect(mq_alert, [{"name": "pay-trade-service"}], {})
    assert "RocketMQ 消费延迟" in ctx_mq
    assert "GID_pay_order" in ctx_mq
    assert any(sm.CLOUDMONITOR_DATASOURCE_UID in path and 'groupId="GID_pay_order"' in q for path, q in seen_requests)

    # 3. App error alert -> queries OTel span error metrics + Feign errors
    seen_requests.clear()
    err_card = (
        '<card title="应用错误请求速率[每秒错误数]过高">\n'
        "「pro」\n"
        "服务\n\n"
        "**pay-trade-service**\n"
        "时间\n\n"
        "**2026-12-18 11:00:00**\n"
        "编号\n\n"
        "err-001\n"
        "负责团队\n\n"
        "**平台研发-支付组**\n"
        "相关应用\n\n"
        "**pay-trade-service**\n"
        "等级\n\n"
        "**Critical**\n"
        "---\n"
        "应用错误请求速率过高\n"
        "</card>"
    )
    err_alert = sm.parse_alert_card(_make_bot_msg(message_id="om_e1", position=3, content=err_card))
    assert err_alert is not None
    with httpx.Client(transport=httpx.MockTransport(prom_handler)) as http_client:
        collector = sm.FastContextCollector(mcp_config_path=mcp_cfg, http_client=http_client)
        ctx_err, _ = collector.collect(err_alert, [{"name": "pay-trade-service"}], {})
    assert "SQLTransientConnectionException" in ctx_err
    assert any("feign_client_response_code_total" in q for _, q in seen_requests)

    # 4. OceanBase & XXL-JOB routing
    seen_requests.clear()
    ob_card = (
        '<card title="OceanBase 租户CPU使用率超限-Critical">\n'
        "「pro」\n"
        "OceanBase\n\n"
        "**risk_decision**\n"
        "时间\n\n"
        "**2026-12-18 12:00:00**\n"
        "编号\n\n"
        "ob-001\n"
        "负责团队\n\n"
        "**平台研发-风控组**\n"
        "相关应用\n\n"
        "**content-audit-service**\n"
        "等级\n\n"
        "**Critical**\n"
        "---\n"
        "OceanBase CPU 超限\n"
        "</card>"
    )
    ob_alert = sm.parse_alert_card(_make_bot_msg(message_id="om_ob1", position=4, content=ob_card))
    assert ob_alert is not None
    with httpx.Client(transport=httpx.MockTransport(prom_handler)) as http_client:
        collector = sm.FastContextCollector(mcp_config_path=mcp_cfg, http_client=http_client)
        collector.collect(ob_alert, [{"name": "content-audit-service"}], {})
    assert any('ob_sysstat{stat_id="140013"' in q and "risk_decision" in q for _, q in seen_requests)
    assert any("ob_clog_max_sync_delay_seconds" in q for _, q in seen_requests)


def test_cockpit_exit0_network_and_auth_error_classification(tmp_path, monkeypatch):
    # 1. Exit-0 Go network error (the exact bug that previously printed "返回非数组 JSON")
    net_stdout = 'Get "https://crane-api.aihuishou.com/api/v1/apps?onlyMine=true": dial tcp: lookup crane-api.aihuishou.com: no such host\n'
    monkeypatch.setattr(
        sm.subprocess,
        "run",
        lambda cmd, **kw: CompletedProcess(cmd, 0, stdout=net_stdout, stderr=""),
    )
    resolver = sm.CockpitOwnershipResolver(cockpit_binary="/opt/homebrew/bin/cockpit", cache_path=tmp_path / "cache.json")
    with pytest.raises(sm.OwnershipError) as exc_net:
        resolver.ensure_loaded(force=True)
    assert exc_net.value.kind == "network"
    assert "无法连接 Crane 内网接口" in str(exc_net.value)
    assert "内网/VPN" in (exc_net.value.fix or "")
    assert resolver.last_error_kind == "network"

    prober = sm.ToolHealthProber(cockpit_binary="/opt/homebrew/bin/cockpit")
    st_net = prober.probe_cockpit()
    assert st_net.ok is False
    assert "无法连接 Crane 内网接口" in (st_net.reason or "")

    # 2. Exit-0 auth/token failure -> recommends `cockpit auth <ACCESS_TOKEN>`
    monkeypatch.setattr(
        sm.subprocess,
        "run",
        lambda cmd, **kw: CompletedProcess(cmd, 0, stdout=json.dumps({"message": "401 Unauthorized: invalid token"}), stderr=""),
    )
    with pytest.raises(sm.OwnershipError) as exc_auth:
        resolver.ensure_loaded(force=True)
    assert exc_auth.value.kind == "auth"
    assert "cockpit auth <ACCESS_TOKEN>" in (exc_auth.value.fix or "")
    assert resolver.last_error_kind == "auth"

    st_auth = prober.probe_cockpit()
    assert st_auth.ok is False
    assert "cockpit auth <ACCESS_TOKEN>" in (st_auth.fix or "")


def test_stale_cockpit_suppresses_offline_network_dm_but_alerts_on_auth_error(tmp_path):
    class StaleOwnership(FakeOwnership):
        def __init__(self, *, last_error: str, last_error_kind: str, last_error_fix: str):
            super().__init__({"logistics-service": {"name": "logistics-service"}})
            self.last_error = last_error
            self.last_error_kind = last_error_kind
            self.last_error_fix = last_error_fix

    non_owned_card = (
        '<card title="应用错误请求速率[每秒错误数]过高">\n'
        "「pro」\n"
        "服务\n\n"
        "**recycle-business-center**\n"
        "时间\n\n"
        "**2026-12-22 00:25:00**\n"
        "编号\n\n"
        "non-owned-1\n"
        "负责团队\n\n"
        "**其他团队**\n"
        "相关应用\n\n"
        "**recycle-business-center**\n"
        "等级\n\n"
        "**Critical**\n"
        "---\n"
        "非本人应用告警\n"
        "</card>"
    )
    page = [_make_bot_msg(message_id="om_off_1", position=501, content=non_owned_card)]

    # Case A: offline intranet/VPN (kind="network") with valid cache -> skip noisy midnight DM
    state_net = tmp_path / "state_net.json"
    sm.save_state({"initialized": True, "last_message_position": 500}, state_net)
    notifier_net = FakeNotifier()
    mon_net = sm.SreAlertMonitor(
        reader=FakeReader(pages=[page]),
        ownership=StaleOwnership(
            last_error="cockpit app list 失败：无法连接 Crane 内网接口（no such host）",
            last_error_kind="network",
            last_error_fix="确认本机已接入公司内网/VPN 且网络畅通",
        ),
        diagnoser=FakeDiagnoser(sm.DiagnosisResult(ok=True, markdown="ok")),
        notifier=notifier_net,
        state_file=state_net,
        archive_dir=tmp_path / "a1",
        rere_dir=tmp_path,
    )
    out_net = mon_net.poll_once()
    assert out_net["skipped_not_owned"] == 1
    assert notifier_net.calls == []

    # Case B: genuine auth failure (kind="auth") with cache -> DO send DM with `cockpit auth <ACCESS_TOKEN>`
    state_auth = tmp_path / "state_auth.json"
    sm.save_state({"initialized": True, "last_message_position": 500}, state_auth)
    notifier_auth = FakeNotifier()
    mon_auth = sm.SreAlertMonitor(
        reader=FakeReader(pages=[page]),
        ownership=StaleOwnership(
            last_error="cockpit app list 失败：Crane 认证或权限异常（401 Unauthorized）",
            last_error_kind="auth",
            last_error_fix="执行 cockpit auth <ACCESS_TOKEN> 重新认证 Crane",
        ),
        diagnoser=FakeDiagnoser(sm.DiagnosisResult(ok=True, markdown="ok")),
        notifier=notifier_auth,
        state_file=state_auth,
        archive_dir=tmp_path / "a2",
        rere_dir=tmp_path,
    )
    out_auth = mon_auth.poll_once()
    assert out_auth["skipped_not_owned"] == 1
    assert len(notifier_auth.calls) == 1
    assert "cockpit auth <ACCESS_TOKEN>" in notifier_auth.calls[0]["markdown"]


def test_fast_context_collector_cockpit_122_metadata_clusters_and_alert_commands(tmp_path, monkeypatch):
    mcp_cfg = tmp_path / "mcp.json"
    mcp_cfg.write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")

    commands: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        if "cockpit" in cmd[0]:
            if cmd[1:3] == ["app", "info"]:
                return CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(
                        [
                            {
                                "Name": "logistics-service",
                                "Namespace": "python-service",
                                "LogPath": "opt-logistics-custom",
                                "TechStack": "Python",
                                "RepoURL": "https://code.aihuishou.com/opt-service/opt-logistics",
                            }
                        ]
                    ),
                    stderr="",
                )
            if cmd[1:4] == ["app", "cluster", "list"]:
                return CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(
                        [
                            {"Cluster": "prod-hk", "Active": "true", "Environment": "pro"},
                            {"Cluster": "prod-jd-cloud", "Active": "true", "Environment": "pro"},
                            {"Cluster": "prod-old", "Active": "false", "Environment": "pro"},
                        ]
                    ),
                    stderr="",
                )
            if cmd[1:3] == ["alert", "describe"]:
                return CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(
                        {
                            "id": 86456,
                            "status": "firing",
                            "objectType": "mysql",
                            "objectId": "mysql-rds-01",
                            "followupStatus": "已跟进",
                            "feedbackContent": "硬扛",
                            "feedbackDetail": "迁移中",
                            "silenced": False,
                            "links": [{"name": "仪表盘", "url": "https://grafana.aihuishou.com/d/abc"}],
                        }
                    ),
                    stderr="",
                )
            if cmd[1:3] == ["alert", "related"]:
                return CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps(
                        [
                            {"ID": "86456", "Status": "firing", "Severity": "Critical", "Name": "self", "StartsAt": "2026-12-18"},
                            {"ID": "79026", "Status": "firing", "Severity": "Warning", "Name": "TiDB 硬盘占用超过70%-WARN", "StartsAt": "2026-12-17"},
                        ]
                    ),
                    stderr="",
                )
            if cmd[1:4] == ["service", "workload", "list"]:
                cluster = cmd[cmd.index("--cluster") + 1]
                ns = cmd[cmd.index("--namespace") + 1]
                return CompletedProcess(cmd, 0, stdout=json.dumps([{"Name": f"wl-{cluster}-{ns}", "Ready": "2/2", "Age": "1d"}]), stderr="")
            if cmd[1:4] == ["service", "pod", "list"]:
                return CompletedProcess(cmd, 0, stdout=json.dumps([{"Name": "p1", "Status": "Running", "RestartCount": "0"}]), stderr="")
        if "ve" in cmd[0]:
            return CompletedProcess(cmd, 0, stdout=json.dumps({"data": {"AnalysisResult": {"Data": []}}}), stderr="")
        return CompletedProcess(cmd, 0, stdout="[]", stderr="")

    monkeypatch.setattr(sm.subprocess, "run", fake_run)
    card_with_id = MYSQL_ALERT_CARD + "\n---\n[详情](https://crane.aihuishou.com/dev/alert/86456)\n</card>"
    alert = sm.parse_alert_card(_make_bot_msg(message_id="om_c122", position=1, content=card_with_id))
    assert alert is not None
    collector = sm.FastContextCollector(cockpit_binary="/opt/homebrew/bin/cockpit", ve_binary="/nvm/bin/ve", mcp_config_path=mcp_cfg)
    ctx_md, _ = collector.collect(alert, [{"name": "logistics-service"}], {})

    assert "ID=86456" in ctx_md
    assert "实时状态=firing" in ctx_md
    assert "反馈=硬扛(迁移中)" in ctx_md
    assert "Namespace=python-service" in ctx_md
    assert "LogPath=opt-logistics-custom" in ctx_md
    assert "wl-prod-jd-cloud-python-service" in ctx_md
    assert "wl-prod-hk-python-service" in ctx_md
    assert "wl-prod-old" not in ctx_md
    assert "TiDB 硬盘占用超过70%-WARN" in ctx_md
    assert "opt-logistics-custom" in ctx_md  # injected into TLS topic candidates!

    prompt = sm.build_diagnosis_prompt(alert, [{"name": "logistics-service"}], {}, fast_context_markdown=ctx_md)
    assert "cockpit app info" in prompt
    assert "cockpit alert describe" in prompt
    assert "cockpit auth <ACCESS_TOKEN>" in prompt






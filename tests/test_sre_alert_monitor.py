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

    def analyze(self, alert, matched_apps, local_repos, *, preflight_statuses=None):
        self.calls.append((alert.alert_code, [m["name"] for m in matched_apps], local_repos, preflight_statuses))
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
    with pytest.raises(sm.OwnershipError, match="错误消息"):
        resolver.match_owned_apps(["logistics-service"])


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
    assert "### 4. 现阶段最快止血方案" in notifier.calls[1]["markdown"]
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
    assert dm.index("【工具不可用提醒】") < dm.index("### 1. 现象与影响评估")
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


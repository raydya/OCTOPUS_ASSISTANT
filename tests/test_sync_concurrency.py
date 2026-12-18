"""Historical HTTP reads must not hold database connections or overwrite newer sync cursors."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event, Lock

import pytest
from conftest import ok
from sqlalchemy import text

from app.errors import AppError, FeishuError
from app.models import Account, ApprovalInstance, ApprovalTask, Chat, SyncState

pytestmark = pytest.mark.integration


def test_blocked_history_http_does_not_hold_write_lock(make_app):
    entered, release = Event(), Event()

    def handler(request):
        if request.url.path.endswith("/chats"):
            entered.set()
            assert release.wait(5), "test did not release historical HTTP"
            return ok({"items": [], "has_more": False})
        pytest.fail(f"Unexpected API: {request.url.path}")

    app = make_app(handler)
    with ThreadPoolExecutor(max_workers=1) as pool:
        history = pool.submit(app.state.sync.run, "chats")
        try:
            assert entered.wait(3)
            assert app.state.sessions.kw["bind"].pool.checkedout() == 0, "HTTP retained a database connection"
            with app.state.sessions.begin() as db:
                assert db.scalar(text("SELECT pg_try_advisory_xact_lock(81024002)"))
        finally:
            release.set()
            history.result(timeout=3)


@pytest.mark.parametrize("resuming", [False, True])
def test_late_batch_cannot_overwrite_another_readers_committed_cursor(make_app, resuming):
    entered, release, counter_lock = Event(), Event(), Lock()
    calls = 0

    def handler(_request):
        nonlocal calls
        with counter_lock:
            calls += 1
            first = calls == 1
        if first:
            entered.set()
            assert release.wait(5)
        identifier = "oc_stale" if first else "oc_new"
        return ok({
            "items": [{"chat_id": identifier, "name": identifier}],
            "has_more": not first, "page_token": "next-new" if not first else None,
        })

    app = make_app(handler)
    if resuming:
        with app.state.sessions.begin() as db:
            db.add(SyncState(
                resource="chats", generation="original", parameters={},
                has_more=True, page_token="previous",
            ))
    with ThreadPoolExecutor(max_workers=1) as pool:
        stale = pool.submit(app.state.sync.run, "chats")
        try:
            assert entered.wait(3)
            assert app.state.sync.run("chats")["has_more"]
        finally:
            release.set()
        with pytest.raises(AppError) as caught:
            stale.result(timeout=3)
        assert caught.value.code == "sync_cursor_changed"
    with app.state.sessions() as db:
        state = db.get(SyncState, "chats")
        assert state.has_more and state.page_token == "next-new"
        assert db.get(Chat, "oc_new") and not db.get(Chat, "oc_stale")


def test_late_instance_read_cannot_overwrite_a_newer_instance(make_app):
    entered, release, counter_lock = Event(), Event(), Lock()
    calls = 0

    def handler(_request):
        nonlocal calls
        with counter_lock:
            calls += 1
            first = calls == 1
        if first:
            entered.set()
            assert release.wait(5)
        return ok({"instance_code": "i_one", "status": "PENDING" if first else "APPROVED"})

    app = make_app(handler)
    with app.state.sessions.begin() as db:
        db.add(ApprovalTask(
            task_id="t_one", instance_code="i_one", topic="1", title="approval",
            status="1", initiator_name="", raw={}, generation="seed",
        ))
    with ThreadPoolExecutor(max_workers=1) as pool:
        stale = pool.submit(app.state.sync.run, "instance:i_one")
        try:
            assert entered.wait(3)
            app.state.sync.run("instance:i_one")
        finally:
            release.set()
        with pytest.raises(AppError) as caught:
            stale.result(timeout=3)
        assert caught.value.code == "sync_cursor_changed"
    with app.state.sessions() as db:
        assert db.get(ApprovalInstance, "i_one").raw["status"] == "APPROVED"


def test_account_change_during_http_does_not_publish_old_accounts_data(make_app):
    entered, release = Event(), Event()

    def handler(_request):
        entered.set()
        assert release.wait(5)
        return ok({"items": [{"chat_id": "oc_wrong", "name": "old owner"}], "has_more": False})

    app = make_app(handler)
    with ThreadPoolExecutor(max_workers=1) as pool:
        stale = pool.submit(app.state.sync.run, "chats")
        try:
            assert entered.wait(3)
            with app.state.sessions.begin() as db:
                db.get(Account, 1).open_id = "ou_changed"
        finally:
            release.set()
        with pytest.raises(AppError) as caught:
            stale.result(timeout=3)
        assert caught.value.code == "sync_owner_changed"
    with app.state.sessions() as db:
        assert db.get(Chat, "oc_wrong") is None
        assert db.get(SyncState, "chats") is None


def test_invalid_later_page_rolls_back_all_rows_and_cursor(make_app, settings):
    settings.sync_page_limit = 2

    def handler(request):
        if request.url.params.get("page_token") is None:
            return ok({"items": [{"chat_id": "oc_first"}], "has_more": True, "page_token": "next"})
        return ok({"items": [{}], "has_more": False})

    app = make_app(handler)
    with pytest.raises(FeishuError):
        app.state.sync.run("chats")
    with app.state.sessions() as db:
        assert db.get(Chat, "oc_first") is None
        assert db.get(SyncState, "chats") is None

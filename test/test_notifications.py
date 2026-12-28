"""账号异常通知的持久化重试。"""
from __future__ import annotations

import itertools
import subprocess
import sys
from datetime import timedelta
from unittest.mock import Mock

import pytest

from app import checkin, db, notifications
from app import config as cfg
from app.clock import local_now, to_local_iso
from app.crypto import encrypt_secret

_ids = itertools.count()


@pytest.fixture()
def account():
    now = to_local_iso(local_now(cfg.config.tz))
    user = db.upsert_user(f"notice-{next(_ids)}@example.com", now)
    row = db.insert_account({
        "user_id": user["id"], "csu_username": f"notice-{next(_ids)}",
        "password_enc": encrypt_secret("test"), "enabled": 1,
        "created_at": now, "updated_at": now,
    })
    yield row
    db.delete_user(user["email"])


def reject(account):
    error = RuntimeError("学号或密码错误")
    checkin.mark_auth_failure(account["id"], error, str(error))


def test_failed_notice_waits_then_retries(account, monkeypatch):
    now = local_now(cfg.config.tz)
    monkeypatch.setattr(notifications, "local_now", lambda _tz: now)
    sender = Mock(side_effect=[RuntimeError("邮件暂不可用"), {"sent": True}])
    monkeypatch.setattr(notifications, "send_credential_invalid_notice", sender)

    reject(account)
    task = db.get_credential_notice(account["id"])
    assert task["attempts"] == 1
    assert task["next_at"] == to_local_iso(now + timedelta(seconds=notifications.NOTICE_RETRY_SECONDS))
    assert db.get_account_by_id(account["id"])["enabled"] == 0

    notifications.retry_credential_notices()
    assert sender.call_count == 1
    now += timedelta(seconds=notifications.NOTICE_RETRY_SECONDS)
    notifications.retry_credential_notices()
    assert sender.call_count == 2
    assert db.get_credential_notice(account["id"]) is None


@pytest.mark.parametrize("result", [RuntimeError("发送失败"), {"sent": False}])
def test_notice_attempts_are_bounded(account, monkeypatch, result):
    now = local_now(cfg.config.tz)
    monkeypatch.setattr(notifications, "local_now", lambda _tz: now)
    sender = Mock(side_effect=result) if isinstance(result, Exception) else Mock(return_value=result)
    monkeypatch.setattr(notifications, "send_credential_invalid_notice", sender)

    reject(account)
    for _ in range(notifications.MAX_NOTICE_ATTEMPTS + 1):
        now += timedelta(seconds=notifications.NOTICE_RETRY_SECONDS)
        notifications.retry_credential_notices()

    assert sender.call_count == notifications.MAX_NOTICE_ATTEMPTS
    assert db.get_credential_notice(account["id"])["attempts"] == notifications.MAX_NOTICE_ATTEMPTS
    reject(account)
    assert sender.call_count == notifications.MAX_NOTICE_ATTEMPTS


@pytest.mark.parametrize("recovery", ["update", "clear", "delete"])
def test_recovery_or_deletion_cancels_pending_notice(account, monkeypatch, recovery):
    sender = Mock(side_effect=RuntimeError("发送失败"))
    monkeypatch.setattr(notifications, "send_credential_invalid_notice", sender)
    reject(account)
    if recovery == "update":
        db.update_account(account["id"], {"auth_error": "", "enabled": 1})
    elif recovery == "clear":
        db.set_auth_error(account["id"], "")
    else:
        db.delete_account(account["user_id"], account["id"])

    notifications.retry_credential_notices()
    assert sender.call_count == 1
    assert db.get_credential_notice(account["id"]) is None


def test_notification_resumes_in_a_new_process(account, monkeypatch):
    monkeypatch.setattr(notifications, "send_credential_invalid_notice", Mock(side_effect=RuntimeError("发送失败")))
    reject(account)
    db._exec("UPDATE credential_notices SET next_at = ? WHERE account_id = ?",
             ("2000-01-01T00:00:00", account["id"]))
    script = """
from app import notifications
def send(*args):
    print('simulated-mail')
    return {'sent': True}
notifications.send_credential_invalid_notice = send
notifications.retry_credential_notices()
"""
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=10)

    assert result.returncode == 0, result.stderr
    assert result.stdout.count("simulated-mail") == 1
    assert db.get_credential_notice(account["id"]) is None


def test_auth_error_and_notice_are_committed_together(account, monkeypatch):
    def fail(*_args):
        raise RuntimeError("写入任务失败")

    monkeypatch.setattr(db, "queue_credential_notice", fail)
    with pytest.raises(RuntimeError, match="写入任务失败"):
        reject(account)

    saved = db.get_account_by_id(account["id"])
    assert saved["auth_error"] == ""
    assert saved["enabled"] == 1


def test_tick_processes_notices(monkeypatch):
    from app import scheduler

    retry_cred = Mock()
    retry_sched = Mock()
    retry_fail = Mock()
    monkeypatch.setattr(scheduler, "_lease_owner", None)
    monkeypatch.setattr(scheduler, "run_verifications", lambda: [])
    monkeypatch.setattr(scheduler, "run_batch", lambda: [])
    monkeypatch.setattr(scheduler, "refresh_logins", lambda: [])
    monkeypatch.setattr(scheduler, "retry_credential_notices", retry_cred)
    monkeypatch.setattr(scheduler, "retry_schedule_notices", retry_sched)
    monkeypatch.setattr(scheduler, "retry_checkin_failure_notices", retry_fail)

    scheduler.tick()

    retry_cred.assert_called_once_with()
    retry_sched.assert_called_once_with()
    retry_fail.assert_called_once_with()


def test_checkin_failure_notice_only_after_daily_retries_exhausted(account, monkeypatch):
    from datetime import datetime

    from app import scheduler
    from app.domain import CheckinStatus, Trigger

    now = datetime(2026, 12, 28, 21, 0)  # noqa: DTZ001
    monkeypatch.setattr(scheduler, "local_now", lambda _tz: now)
    monkeypatch.setattr(notifications, "local_now", lambda _tz: now)
    monkeypatch.setattr(notifications, "mailer_enabled", lambda: True)
    sender = Mock(return_value={"sent": True})
    monkeypatch.setattr(notifications, "send_checkin_failed_notice", sender)

    def fail_checkin(acct, trigger):
        run_at = to_local_iso(now)
        db.add_record(acct["id"], run_at, trigger, CheckinStatus.FAILED, "位置校验未通过")
        db.update_account(acct["id"], {
            "last_run_at": run_at, "last_status": CheckinStatus.FAILED, "last_message": "位置校验未通过",
        })
        return {"status": CheckinStatus.FAILED, "message": "位置校验未通过", "dksj": None}

    monkeypatch.setattr(scheduler, "run_checkin", fail_checkin)

    # 第 1、2 次失败不应发邮件
    scheduler.run_batch(accounts=[db.get_account_by_id(account["id"])])
    assert sender.call_count == 0
    assert db.get_checkin_failure_notice(account["id"]) is None

    now += timedelta(minutes=scheduler.RETRY_INTERVAL_MINUTES)
    scheduler.run_batch(accounts=[db.get_account_by_id(account["id"])])
    assert sender.call_count == 0
    assert db.get_checkin_failure_notice(account["id"]) is None

    # 第 3 次重试耗尽后发 1 封提醒邮件
    now += timedelta(minutes=scheduler.RETRY_INTERVAL_MINUTES)
    scheduler.run_batch(accounts=[db.get_account_by_id(account["id"])])
    assert sender.call_count == 1
    args = sender.call_args[0]
    assert args[1] == account["csu_username"]
    assert args[2] == "2026-12-28"
    assert "位置校验未通过" in args[3]
    notice = db.get_checkin_failure_notice(account["id"])
    assert notice is not None and notice["sent"] == 1 and notice["day"] == "2026-12-28"

    # 同日即便强制再次失败也不再重复发第二封
    now += timedelta(minutes=scheduler.RETRY_INTERVAL_MINUTES)
    scheduler.run_batch(trigger=Trigger.SCHEDULE, force=True, accounts=[db.get_account_by_id(account["id"])])
    assert sender.call_count == 1


def test_checkin_failure_notice_after_verification_exhausts_retries(account, monkeypatch):
    from datetime import datetime

    from app import scheduler
    from app.domain import CheckinStatus, Trigger

    base = datetime(2026, 12, 28, 21, 0)  # noqa: DTZ001
    monkeypatch.setattr(scheduler, "local_now", lambda _tz: base + timedelta(minutes=22))
    monkeypatch.setattr(notifications, "local_now", lambda _tz: base + timedelta(minutes=22))
    monkeypatch.setattr(notifications, "mailer_enabled", lambda: True)
    sender = Mock(return_value={"sent": True})
    monkeypatch.setattr(notifications, "send_checkin_failed_notice", sender)

    # 前两次定时尝试已失败
    for offset in (0, 10):
        db.add_record(account["id"], to_local_iso(base + timedelta(minutes=offset)),
                      Trigger.SCHEDULE, CheckinStatus.FAILED, "上游超时")

    third_run_at = to_local_iso(base + timedelta(minutes=20))
    db.upsert_verification(account["id"], third_run_at, Trigger.SCHEDULE,
                           to_local_iso(base + timedelta(minutes=21)), third_run_at, "PA")

    def resolve_failed(acct):
        msg = "提交返回成功但复核未通过，请手动确认"
        db.add_record(acct["id"], third_run_at, Trigger.SCHEDULE, CheckinStatus.FAILED, msg)
        db.update_account(acct["id"], {
            "last_run_at": third_run_at, "last_status": CheckinStatus.FAILED, "last_message": msg,
        })
        db.delete_verification(acct["id"])
        return {"status": CheckinStatus.FAILED, "message": msg, "dksj": None}

    monkeypatch.setattr(scheduler, "resolve_verification", resolve_failed)
    monkeypatch.setattr(scheduler, "pending_verifications",
                        lambda _limit: [db.get_verification(account["id"])])

    results = scheduler.run_verifications()
    assert len(results) == 1
    assert sender.call_count == 1
    assert sender.call_args[0][2] == "2026-12-28"
    assert "复核未通过" in sender.call_args[0][3]


def test_checkin_failure_notice_retries_bounds_and_resets_next_day(account, monkeypatch):
    from datetime import datetime

    now = datetime(2026, 12, 28, 21, 20)  # noqa: DTZ001
    monkeypatch.setattr(notifications, "local_now", lambda _tz: now)
    monkeypatch.setattr(notifications, "mailer_enabled", lambda: True)
    sender = Mock(side_effect=[
        RuntimeError("SMTP 暂不可用"),
        RuntimeError("SMTP 仍不可用"),
        RuntimeError("SMTP 第3次失败"),
        {"sent": True},
    ])
    monkeypatch.setattr(notifications, "send_checkin_failed_notice", sender)

    notifications.queue_checkin_failure_notice(account["id"], "2026-12-28", "接口异常")
    notifications.send_checkin_failure_notice(account["id"])
    assert sender.call_count == 1

    # 未到重试间隔不重发
    notifications.retry_checkin_failure_notices()
    assert sender.call_count == 1

    # 最多重试 MAX_NOTICE_ATTEMPTS 次
    for _ in range(notifications.MAX_NOTICE_ATTEMPTS + 1):
        now += timedelta(seconds=notifications.NOTICE_RETRY_SECONDS)
        notifications.retry_checkin_failure_notices()
    assert sender.call_count == notifications.MAX_NOTICE_ATTEMPTS
    assert db.get_checkin_failure_notice(account["id"])["sent"] == 0

    # 同一天重复排队不会重置次数
    assert notifications.queue_checkin_failure_notice(account["id"], "2026-12-28", "再次失败") is False
    notifications.retry_checkin_failure_notices()
    assert sender.call_count == notifications.MAX_NOTICE_ATTEMPTS

    # 次日失败可重新登记并发送
    now = datetime(2026, 12, 29, 21, 20)  # noqa: DTZ001
    assert notifications.queue_checkin_failure_notice(account["id"], "2026-12-29", "次日失败") is True
    notifications.send_checkin_failure_notice(account["id"])
    assert sender.call_count == notifications.MAX_NOTICE_ATTEMPTS + 1
    assert db.get_checkin_failure_notice(account["id"])["sent"] == 1
    assert db.get_checkin_failure_notice(account["id"])["day"] == "2026-12-29"


def test_checkin_failure_notice_skips_bad_credentials_and_cancels_when_settled(account, monkeypatch):
    from datetime import datetime

    from app.domain import AuthError, CheckinStatus

    now = datetime(2026, 12, 28, 21, 20)  # noqa: DTZ001
    monkeypatch.setattr(notifications, "local_now", lambda _tz: now)
    monkeypatch.setattr(notifications, "mailer_enabled", lambda: True)
    sender = Mock(return_value={"sent": True})
    monkeypatch.setattr(notifications, "send_checkin_failed_notice", sender)

    # 场景1：当日手动补打成功后，待重试的失败通知被取消
    notifications.queue_checkin_failure_notice(account["id"], "2026-12-28", "网络异常")
    db.update_account(account["id"], {
        "last_status": CheckinStatus.SUCCESS,
        "last_run_at": "2026-12-28T21:25:00",
    })
    notifications.send_checkin_failure_notice(account["id"])
    sender.assert_not_called()
    assert db.get_checkin_failure_notice(account["id"]) is None

    # 场景2：密码错误已由 credential_invalid 通知，不重复发送打卡失败提醒
    db.update_account(account["id"], {
        "last_status": CheckinStatus.FAILED,
        "last_run_at": "2026-12-28T21:30:00",
        "auth_error": AuthError.BAD_CREDENTIALS,
    })
    notifications.queue_checkin_failure_notice(account["id"], "2026-12-28", "学号或密码错误")
    notifications.send_checkin_failure_notice(account["id"])
    sender.assert_not_called()
    assert db.get_checkin_failure_notice(account["id"]) is None


def test_checkin_failure_notice_notifies_immediately_on_locked_auth_error(account, monkeypatch):
    from datetime import datetime

    from app import scheduler
    from app.domain import AuthError, CheckinStatus

    now = datetime(2026, 12, 28, 21, 0)  # noqa: DTZ001
    monkeypatch.setattr(scheduler, "local_now", lambda _tz: now)
    monkeypatch.setattr(notifications, "local_now", lambda _tz: now)
    monkeypatch.setattr(notifications, "mailer_enabled", lambda: True)
    sender = Mock(return_value={"sent": True})
    monkeypatch.setattr(notifications, "send_checkin_failed_notice", sender)

    def locked_checkin(acct, trigger):
        run_at = to_local_iso(now)
        db.add_record(acct["id"], run_at, trigger, CheckinStatus.FAILED, "账号已锁定")
        db.update_account(acct["id"], {
            "last_run_at": run_at,
            "last_status": CheckinStatus.FAILED,
            "last_message": "账号已锁定",
            "auth_error": AuthError.LOCKED,
        })
        return {"status": CheckinStatus.FAILED, "message": "账号已锁定", "dksj": None}

    monkeypatch.setattr(scheduler, "run_checkin", locked_checkin)

    scheduler.run_batch(accounts=[db.get_account_by_id(account["id"])])
    assert sender.call_count == 1
    assert "账号已锁定" in sender.call_args[0][3]


def test_disabled_mail_preserves_checkin_failure_notice_until_enabled(account, monkeypatch):
    from datetime import datetime

    now = datetime(2026, 12, 28, 21, 20)  # noqa: DTZ001
    monkeypatch.setattr(notifications, "local_now", lambda _tz: now)
    sender = Mock(return_value={"sent": True})
    monkeypatch.setattr(notifications, "send_checkin_failed_notice", sender)
    monkeypatch.setattr(notifications, "mailer_enabled", lambda: False)

    notifications.queue_checkin_failure_notice(account["id"], "2026-12-28", "接口异常")
    notifications.send_checkin_failure_notice(account["id"])
    notifications.retry_checkin_failure_notices()
    sender.assert_not_called()
    assert db.get_checkin_failure_notice(account["id"])["attempts"] == 0

    monkeypatch.setattr(notifications, "mailer_enabled", lambda: True)
    notifications.retry_checkin_failure_notices()
    sender.assert_called_once()
    assert db.get_checkin_failure_notice(account["id"])["sent"] == 1


def test_maintenance_purges_old_checkin_failure_notices(account, monkeypatch):
    from datetime import datetime

    from app import scheduler

    monkeypatch.setattr(scheduler, "_lease_owner", None)
    now = datetime(2026, 12, 30, 3, 0)  # noqa: DTZ001
    monkeypatch.setattr(scheduler, "local_now", lambda _tz: now)

    db.queue_checkin_failure_notice(account["id"], "2026-12-27", "三天前失败", "2026-12-27T21:20:00")
    scheduler.maintenance()
    assert db.get_checkin_failure_notice(account["id"]) is None

    db.queue_checkin_failure_notice(account["id"], "2026-12-29", "昨天失败", "2026-12-29T21:20:00")
    scheduler.maintenance()
    assert db.get_checkin_failure_notice(account["id"]) is not None

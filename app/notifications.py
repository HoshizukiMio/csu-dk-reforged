"""账号异常通知及失败重试。"""
from __future__ import annotations

from datetime import timedelta

from . import config as cfg
from . import db
from .clock import local_now, to_local_iso
from .domain import DAY_SETTLED, AuthError
from .locks import lock_for
from .log import log_event
from .mailer import (
    mailer_enabled,
    send_checkin_failed_notice,
    send_credential_invalid_notice,
    send_schedule_reset_notice,
)
from .redaction import scrub_detail
from .validate import not_before_error

MAX_NOTICE_ATTEMPTS = 3
NOTICE_RETRY_SECONDS = 300


def send_credential_notice(account_id: int) -> None:
    """发送到期通知，失败时保留重试任务。"""
    with lock_for(f"notice:{account_id}"):
        task = db.get_credential_notice(account_id)
        if not task:
            return
        target = db.get_account_notification_target(account_id)
        if not target or target["auth_error"] != AuthError.BAD_CREDENTIALS:
            db.delete_credential_notice(account_id)
            return
        now = local_now(cfg.config.tz)
        if task["attempts"] >= MAX_NOTICE_ATTEMPTS or task["next_at"] > to_local_iso(now):
            return
        # 先记录尝试，进程重启后也受次数上限约束。
        db.attempt_credential_notice(account_id, to_local_iso(now + timedelta(seconds=NOTICE_RETRY_SECONDS)))
        try:
            result = send_credential_invalid_notice(target["email"], target["csu_username"])
        except Exception as error:  # noqa: BLE001 - 邮件失败不影响账号状态
            log_event("account.credential_invalid_notify_failed", level="warning",
                      account_id=account_id, attempt=task["attempts"] + 1,
                      error=scrub_detail(str(error)))
            return
        if result["sent"]:
            db.delete_credential_notice(account_id)
        log_event("account.credential_invalid_notified", account_id=account_id,
                  sent=result["sent"], attempt=task["attempts"] + 1)


def retry_credential_notices(limit: int = 1) -> None:
    now = to_local_iso(local_now(cfg.config.tz))
    for task in db.due_credential_notices(now, MAX_NOTICE_ATTEMPTS, limit):
        with lock_for(f"account:{task['account_id']}"):
            send_credential_notice(task["account_id"])


def reset_not_before(account: dict, fields: dict) -> bool:
    """与学校时段更新同事务执行，清空冲突设置并登记通知。"""
    if "not_before" in fields or not {"checkin_start", "checkin_end"} & fields.keys():
        return False
    updated = {**account, **fields}
    if not not_before_error(updated):
        return False
    fields["not_before"] = None
    db.queue_schedule_notice(account["id"], account["not_before"],
                             updated["checkin_start"], updated["checkin_end"])
    return True


def retry_schedule_notices(limit: int = 1) -> None:
    if not mailer_enabled():
        return
    now = local_now(cfg.config.tz)
    for pending in db.due_schedule_notices(to_local_iso(now), MAX_NOTICE_ATTEMPTS, limit):
        account_id = pending["account_id"]
        with lock_for(f"account:{account_id}"):
            task = db.get_schedule_notice(account_id)
            if not task:
                continue
            if task["attempts"] >= MAX_NOTICE_ATTEMPTS:
                _discard_schedule_notice(account_id)
                continue
            if task["next_at"] > to_local_iso(now):
                continue
            target = db.get_account_notification_target(account_id)
            if not target:
                db.delete_schedule_notice(account_id)
                continue
            db.attempt_schedule_notice(account_id, to_local_iso(now + timedelta(seconds=NOTICE_RETRY_SECONDS)))
            try:
                result = send_schedule_reset_notice(target["email"], target["csu_username"],
                                                    task["not_before"], task["checkin_start"], task["checkin_end"])
            except Exception as error:  # noqa: BLE001 - 邮件失败保留重试任务
                log_event("account.schedule_notify_failed", level="warning", account_id=account_id,
                          attempt=task["attempts"] + 1, error=scrub_detail(str(error)))
                if task["attempts"] + 1 >= MAX_NOTICE_ATTEMPTS:
                    _discard_schedule_notice(account_id)
                continue
            if result["sent"]:
                db.delete_schedule_notice(account_id)
            elif task["attempts"] + 1 >= MAX_NOTICE_ATTEMPTS:
                _discard_schedule_notice(account_id)
            log_event("account.schedule_notified", account_id=account_id,
                      sent=result["sent"], attempt=task["attempts"] + 1)


def _discard_schedule_notice(account_id: int) -> None:
    db.delete_schedule_notice(account_id)
    log_event("account.schedule_notify_abandoned", level="warning", account_id=account_id,
              attempt=MAX_NOTICE_ATTEMPTS)


def queue_checkin_failure_notice(account_id: int, day: str, reason: str) -> bool:
    """登记当日打卡失败提醒；同一账号同一天仅登记一次。"""
    clean_reason = scrub_detail(reason or "自动打卡失败")
    return db.queue_checkin_failure_notice(
        account_id, day, clean_reason, to_local_iso(local_now(cfg.config.tz)),
    )


def send_checkin_failure_notice(account_id: int) -> None:
    """发送当日打卡失败提醒；失败时保留重试任务，同一天最多成功发送一封。"""
    if not mailer_enabled():
        return
    with lock_for(f"notice:{account_id}"):
        task = db.get_checkin_failure_notice(account_id)
        if not task or task["sent"]:
            return
        target = db.get_account_notification_target(account_id)
        if not target or target["auth_error"] == AuthError.BAD_CREDENTIALS:
            db.delete_checkin_failure_notice(account_id)
            return
        if (target.get("last_status") in DAY_SETTLED
                and str(target.get("last_run_at") or "")[:10] == task["day"]):
            db.delete_checkin_failure_notice(account_id)
            return
        now = local_now(cfg.config.tz)
        if task["attempts"] >= MAX_NOTICE_ATTEMPTS or task["next_at"] > to_local_iso(now):
            return
        # 先记录尝试，进程重启后也受次数上限约束。
        db.attempt_checkin_failure_notice(
            account_id, to_local_iso(now + timedelta(seconds=NOTICE_RETRY_SECONDS)),
        )
        try:
            result = send_checkin_failed_notice(
                target["email"], target["csu_username"], task["day"], task["reason"],
            )
        except Exception as error:  # noqa: BLE001 - 邮件失败不影响账号状态，保留重试任务
            log_event("account.checkin_failure_notify_failed", level="warning",
                      account_id=account_id, day=task["day"], attempt=task["attempts"] + 1,
                      error=scrub_detail(str(error)))
            return
        if result["sent"]:
            db.mark_checkin_failure_notice_sent(account_id, task["day"])
        log_event("account.checkin_failure_notified", account_id=account_id,
                  day=task["day"], sent=result["sent"], attempt=task["attempts"] + 1)


def retry_checkin_failure_notices(limit: int = 1) -> None:
    if not mailer_enabled():
        return
    now = to_local_iso(local_now(cfg.config.tz))
    for task in db.due_checkin_failure_notices(now, MAX_NOTICE_ATTEMPTS, limit):
        with lock_for(f"account:{task['account_id']}"):
            send_checkin_failure_notice(task["account_id"])

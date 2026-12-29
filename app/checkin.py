"""打卡引擎：登录态维护 + 执行一次打卡。"""
from __future__ import annotations

import random
import threading
import time
from datetime import timedelta

import requests

from . import buildings, db, exits
from . import config as cfg
from .clock import local_now, parse_local, to_local_iso
from .crypto import decrypt_secret
from .csu.cas import CasIpFrozenError
from .csu.cas import classify_error as classify_cas_error
from .csu.zhxg import (
    ZhxgClient,
    ZhxgError,
    flag_false,
    flag_true,
    is_auth_expired,
    is_transient_error,
)
from .domain import DAY_SETTLED, AccountRow, AuthError, CheckinResult, CheckinStatus, Trigger
from .errors import (
    AppError,
    ExitUnreachableError,
    LoginPausedError,
    MasterKeyInvalidError,
    MasterKeyMissingError,
    RateLimitError,
    SecretDecryptError,
)
from .locks import lock_for
from .log import log_account_enabled_changed, log_event
from .notifications import reset_not_before, send_credential_notice
from .ratelimit import FailureCooldown, SlidingWindow
from .redaction import scrub_detail
from .validate import account_checkin_window, before_account_start, parse_window

_login_paused_until = 0.0
_cas_gate = threading.Semaphore(cfg.config.cas_concurrency)
_credential_failures = FailureCooldown(cfg.config.cred_fail_max,
                                       cfg.config.cred_fail_cooldown_seconds)
_user_failures = FailureCooldown(cfg.config.cred_fail_max_user,
                                 cfg.config.cred_fail_cooldown_seconds)
_ip_failures = FailureCooldown(cfg.config.cred_fail_max_ip,
                               cfg.config.cred_fail_cooldown_seconds)
_global_attempts = (SlidingWindow(60_000, cfg.config.cas_login_per_minute)
                    if cfg.config.cas_login_per_minute else None)
_attempt_gap = (SlidingWindow(cfg.config.cas_attempt_gap_seconds * 1000, 1)
                if cfg.config.cas_attempt_gap_seconds else None)

_CREDENTIAL_ERRORS = (SecretDecryptError, MasterKeyMissingError, MasterKeyInvalidError)
OK_CODE = "200"
NO_TASK_CODE = "331"
BUSINESS_CODES = frozenset({OK_CODE, NO_TASK_CODE})

_NO_TASK_EXACT = frozenset({
    "您无需打卡",
    "无需打卡",
    "当前没有打卡事项",
    "无打卡事项",
    "生效期内免打卡，无需打卡",
})
_NO_TASK_HINTS = ("无需打卡", "没有打卡事项", "无打卡事项", "免打卡")
_WX_VERIFY_HINTS = ("微信校验", "确认打卡微信", "小程序打卡", "请在微信", "openid", "wxcode", "wx_code")
_NONCE_REFRESH_HINT = "请刷新页面后重新打卡"


class _UpstreamTransientError(Exception):
    """学校业务接口返回临时限流或繁忙（205 / 429 / 503）。"""


def _is_no_task_reason(reason: str) -> bool:
    return reason.strip().rstrip("。！!；;") in _NO_TASK_EXACT


def _is_wx_verify_error(message: str) -> bool:
    lower = str(message or "").lower()
    return any(hint in lower for hint in _WX_VERIFY_HINTS)


def _format_dksj(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()[:19]
    return text or None


def _location_allowed(location: dict) -> bool:
    return flag_true(location.get("canDk")) or flag_true(location.get("bxwz"))


def _transient_message(response: dict) -> str:
    message = str(response.get("message") or "").strip()
    if message:
        return message
    code = str(response.get("code") or response.get("_http_status") or "")
    if code == "503":
        return "系统繁忙，请稍后重试"
    if code == "429":
        return "操作太频繁，请稍后再试"
    return "请求过于频繁，请稍后再试"

VERIFY_RECHECK_SEC = 30.0
VERIFY_MAX_ROUNDS = 3

JITTER_ATTEMPTS = 2

ENTRY_CHECKIN = "checkin"
ENTRY_RELOGIN = "relogin"
ENTRY_REFRESH = "refresh"
ENTRY_CREATE = "create_account"
ENTRY_UPDATE = "update_account"
USER_ENTRIES = frozenset({ENTRY_CREATE, ENTRY_UPDATE})


def login_pause_remaining() -> int:
    return max(0, int(_login_paused_until - time.time()))


def login_paused_until() -> float:
    return _login_paused_until if login_pause_remaining() > 0 else 0.0


def assert_login_allowed() -> None:
    left = login_pause_remaining()
    if left > 0:
        raise LoginPausedError(
            f"学校统一身份认证风控暂停中，约 {left // 60 + 1} 分钟后自动恢复，请稍后再试", left)


def pause_logins(reason: str) -> None:
    global _login_paused_until
    _login_paused_until = time.time() + cfg.config.ip_freeze_cooldown_seconds
    print(f"[checkin] {reason}；暂停登录 {round(cfg.config.ip_freeze_cooldown_seconds / 60)} 分钟", flush=True)


def reset_login_state() -> None:
    global _login_paused_until
    _login_paused_until = 0.0
    for guard in (_credential_failures, _user_failures, _ip_failures):
        guard.reset()
    for limiter in (_global_attempts, _attempt_gap):
        if limiter is not None:
            limiter.reset()


def reset_verifications() -> None:
    db.clear_verifications()


def is_verifying(account_id: int) -> bool:
    return db.get_verification(account_id) is not None


def forget_verification(account_id: int) -> None:
    db.delete_verification(account_id)


def pending_verifications(limit: int) -> list[dict]:
    return db.due_verifications(to_local_iso(local_now(cfg.config.tz)), limit)


def sweep_login_state() -> int:
    return sum(guard.sweep() for guard in (_credential_failures, _user_failures, _ip_failures))


def credential_failure_state(username: str) -> tuple[int, float]:
    return _credential_failures.state(f"u:{username}")


def _guard_keys(username: str, user_id: int | None, ip: str | None) -> list[tuple[str, FailureCooldown]]:
    keys = [(f"u:{username}", _credential_failures)]
    if user_id is not None:
        keys.append((f"id:{user_id}", _user_failures))
    if ip:
        keys.append((f"ip:{ip}", _ip_failures))
    return keys


def _guard_blocked(username: str, user_id: int | None, ip: str | None) -> int:
    return max((guard.blocked_for(key) for key, guard in _guard_keys(username, user_id, ip)),
               default=0)


def _guard_record_failure(username: str, user_id: int | None, ip: str | None) -> int:
    counts = [guard.record_failure(key) for key, guard in _guard_keys(username, user_id, ip)]
    return counts[0]


def _guard_clear(username: str, user_id: int | None, ip: str | None) -> None:
    for key, guard in _guard_keys(username, user_id, ip):
        guard.clear(key)


def _guard_state(username: str, user_id: int | None, ip: str | None) -> tuple[int, float]:
    states = [guard.state(key) for key, guard in _guard_keys(username, user_id, ip)]
    return states[0][0], max(until for _count, until in states)


def _local_from_epoch(epoch: float) -> str:
    if epoch <= 0:
        return ""
    return to_local_iso(local_now(cfg.config.tz) + timedelta(seconds=epoch - time.time()))


def _is_credential_rejection(message: str) -> bool:
    """仅识别学校明确返回的凭据错误。"""
    return classify_cas_error(message) == "badCredentials"


def _audit_login(entry: str, result: str, *, username: str, user_id: int | None,
                 account_id: int | None, ip: str | None, fail_count: int = 0) -> None:
    fails, cooldown_until = _guard_state(username, user_id, ip)
    log_event(
        "checkin.login",
        entry=entry,
        result=result,
        user_id=user_id,
        account_id=account_id,
        ip=ip or "",
        csu_username_tail=username[-4:] if username else "",
        fail_count=fail_count or fails,
        cooldown_until=_local_from_epoch(cooldown_until),
        paused_until=_local_from_epoch(login_paused_until()),
    )


def cas_login(client: ZhxgClient, username: str, password: str | None, *,
              entry: str, user_id: int | None = None, account_id: int | None = None,
              ip: str | None = None) -> str:
    """统一处理登录暂停、凭据冷却和审计。"""
    password_login_checked = False
    failover_retry = False

    def before_password_login() -> None:
        nonlocal password_login_checked
        if password_login_checked:
            return
        remaining = login_pause_remaining()
        if remaining > 0:
            _audit_login(entry, "global_paused", username=username, user_id=user_id,
                         account_id=account_id, ip=ip)
            assert_login_allowed()

        blocked = _guard_blocked(username, user_id, ip)
        if blocked > 0:
            _audit_login(entry, "cred_cooldown", username=username, user_id=user_id,
                         account_id=account_id, ip=ip)
            raise RateLimitError(f"密码连续输错，请 {blocked} 秒后再试", blocked)

        if _attempt_gap is not None and entry in USER_ENTRIES and not failover_retry:
            gap = _attempt_gap.take(username)
            if not gap.ok:
                _audit_login(entry, "login_too_soon", username=username, user_id=user_id,
                             account_id=account_id, ip=ip)
                raise RateLimitError(f"刚提交过，请 {gap.retry_after_sec} 秒后再试",
                                     gap.retry_after_sec)
        password_login_checked = True

    def before_password_submit() -> None:
        if _global_attempts is not None:
            burst = _global_attempts.take("cas")
            if not burst.ok:
                _audit_login(entry, "login_rate_limited", username=username, user_id=user_id,
                             account_id=account_id, ip=ip)
                raise RateLimitError(f"登录请求太密集，请 {burst.retry_after_sec} 秒后再试",
                                     burst.retry_after_sec)

    with _cas_gate:
        while True:
            password_login_checked = False
            try:
                if not client.has_login_cookie():
                    before_password_login()
                html = client.login(username, password, before_password_login=before_password_login,
                                    before_password_submit=before_password_submit)
            except (LoginPausedError, RateLimitError):
                raise
            except CasIpFrozenError as error:
                switched = exits.mark_frozen(client.exit, str(error))
                if switched is None:
                    pause_logins(str(error))
                _audit_login(entry, "ip_frozen", username=username, user_id=user_id,
                             account_id=account_id, ip=ip)
                if switched is None or failover_retry:
                    raise
                client.switch_exit(switched)
                failover_retry = True
                continue
            except ExitUnreachableError:
                # 客户端已冷却故障出口，此处最多换出口重试一次。
                _audit_login(entry, "exit_unreachable", username=username, user_id=user_id,
                             account_id=account_id, ip=ip)
                if not exits.available() or failover_retry:
                    raise
                client.switch_exit()
                failover_retry = True
                continue
            except Exception as error:
                if not isinstance(error, ZhxgError) and _is_credential_rejection(str(error)):
                    count = _guard_record_failure(username, user_id, ip)
                    _audit_login(entry, "bad_credentials", username=username, user_id=user_id,
                                 account_id=account_id, ip=ip, fail_count=count)
                else:
                    result = classify_cas_error(str(error)) or "upstream_error"
                    _audit_login(entry, result, username=username, user_id=user_id,
                                 account_id=account_id, ip=ip)
                raise
            _guard_clear(username, user_id, ip)
            _audit_login(entry, "ok", username=username, user_id=user_id,
                         account_id=account_id, ip=ip)
            return html


def verify_login(username: str, password: str, *, entry: str = ENTRY_CREATE,
                 user_id: int | None = None, account_id: int | None = None,
                 ip: str | None = None) -> dict:
    client = ZhxgClient()
    cas_login(client, username, password, entry=entry, user_id=user_id,
              account_id=account_id, ip=ip)
    data = {}
    try:
        response, _ = _query_status(client)
        if str(response.get("code")) == OK_CODE and isinstance(response.get("data"), dict):
            data = response["data"]
    except Exception as error:  # noqa: BLE001 - 时段查询失败不影响已完成的登录验证
        log_event("account.status_read_failed", level="warning", account_id=account_id,
                  detail=scrub_detail(str(error)))
    return {
        "data": data,
        "session": {
            "token": client.token or "",
            "casual": client.casual,
            "cookies": client.cookies_json(),
        },
    }


def build_client(account: dict) -> ZhxgClient:
    return ZhxgClient(casual=account.get("casual"), token=account.get("token"), cookies=account.get("cookies"))


def _decrypt_password(account: dict) -> str:
    try:
        return decrypt_secret(account["password_enc"])
    except _CREDENTIAL_ERRORS as error:
        raise SecretDecryptError(
            "本地保存的密码无法解密（加密密钥不匹配或数据损坏），请在「编辑账号」里重新提交一次密码",
        ) from error


_CAS_FAILURE_KINDS = {
    "badCredentials": AuthError.BAD_CREDENTIALS,
    "locked": AuthError.LOCKED,
    "captcha": AuthError.OTHER,
    "inactive": AuthError.OTHER,
}


def _failure_kind(error: Exception, message: str) -> AuthError | None:
    """返回账号认证故障；临时错误返回 None。"""
    if isinstance(error, (CasIpFrozenError, ZhxgError)):
        return None
    if isinstance(error, _CREDENTIAL_ERRORS):
        return AuthError.OTHER
    return _CAS_FAILURE_KINDS.get(classify_cas_error(message) or "")


def _disable_broken_credentials(account_id: int, target: dict) -> None:
    if not target.get("enabled"):
        return
    db.update_account(account_id, {"enabled": 0,
                                   "updated_at": to_local_iso(local_now(cfg.config.tz))})
    log_account_enabled_changed(user_id=target["user_id"], account_id=account_id,
                                username=target.get("csu_username") or "",
                                enabled=False, source="auth_failed")


def mark_auth_failure(account_id: int, error: Exception, message: str) -> AuthError | None:
    """记录账号认证故障。"""
    kind = _failure_kind(error, message)
    if kind:
        with db.transaction():
            target = db.get_account_notification_target(account_id)
            db.set_auth_error(account_id, kind)
            if kind == AuthError.BAD_CREDENTIALS and target and target["auth_error"] != kind:
                db.queue_credential_notice(account_id, to_local_iso(local_now(cfg.config.tz)))
        log_event("checkin.auth_failed", account_id=account_id, kind=kind,
                  detail=scrub_detail(message))
        if kind == AuthError.BAD_CREDENTIALS and target:
            _disable_broken_credentials(account_id, target)
            send_credential_notice(account_id)
    return kind


def has_fresh_login(account: dict) -> bool:
    """判断登录态是否属于今天。"""
    if not account.get("token") or not account.get("token_at"):
        return False
    now = local_now(cfg.config.tz)
    issued = parse_local(account["token_at"])
    return issued <= now and account["token_at"][:10] == to_local_iso(now)[:10]


def persist_state(account_id: int, client: ZhxgClient) -> None:
    db.update_account(account_id, {
        "token": client.token or "",
        "casual": client.casual,
        "cookies": client.cookies_json(),
        "token_at": to_local_iso(local_now(cfg.config.tz)),
        "auth_error": "",
    })


def _login(account: dict, *, entry: str = ENTRY_CHECKIN, ip: str | None = None) -> ZhxgClient:
    client = build_client(account)
    try:
        password = _decrypt_password(account)
    except SecretDecryptError:
        password = None
    cas_login(client, account["csu_username"], password, entry=entry,
              user_id=account.get("user_id"), account_id=account.get("id"), ip=ip)
    persist_state(account["id"], client)
    return client


def _locked(account: dict, fn):
    """拿锁后重新读账号：排队期间前一个任务可能刚写回新登录态。"""
    with lock_for(f"account:{account['id']}"):
        fresh = db.get_account_by_id(account["id"])
        if fresh is None:
            raise AppError("账号不存在", status=404, expose=True)
        return fn(fresh)


_relogin_limiter = SlidingWindow(cfg.config.relogin_cooldown_seconds * 1000, 1)


def relogin(account: dict, *, ip: str | None = None) -> dict:
    verdict = _relogin_limiter.take(f"account:{account['id']}")
    if not verdict.ok:
        raise RateLimitError(f"刚上过号，请 {verdict.retry_after_sec} 秒后再试", verdict.retry_after_sec)
    return _locked(account, lambda fresh: _relogin_body(fresh, ip=ip))


def _relogin_body(account: dict, *, ip: str | None = None) -> dict:
    """已持有账号锁：只上号，不打卡。"""
    try:
        _login(account, entry=ENTRY_RELOGIN, ip=ip)
        return {"ok": True, "message": "已重新上号，登录态已更新"}
    except (LoginPausedError, RateLimitError):
        raise
    except Exception as error:  # noqa: BLE001 - 任何失败都要回给界面，不能抛出去
        message = str(error)
        mark_auth_failure(account["id"], error, message)  # 分类用原文，脱敏只给展示
        return {"ok": False, "message": scrub_detail(message)}


def refresh_login(account: dict) -> dict:
    """调度刷新当天登录态，不打卡。"""
    return _locked(account, _refresh_login_body)


def _refresh_login_body(account: dict) -> dict:
    try:
        _login(account, entry=ENTRY_REFRESH)
        return {"ok": True, "message": "已刷新登录态"}
    except (LoginPausedError, RateLimitError, ExitUnreachableError) as error:
        return {"ok": False, "deferred": True, "message": scrub_detail(str(error))}
    except Exception as error:  # noqa: BLE001 - 刷新失败只记账号故障，不写成打卡记录
        message = str(error)
        mark_auth_failure(account["id"], error, message)  # 分类用原文，脱敏只给展示
        return {"ok": False, "message": scrub_detail(message)}


def _paused_result(error: Exception) -> CheckinResult:
    until = login_paused_until() or (time.time() + cfg.config.ip_freeze_cooldown_seconds)
    return {"status": CheckinStatus.FAILED, "message": scrub_detail(str(error)), "dksj": None,
            "paused_until": until}


def run_checkin(account: AccountRow | dict, trigger: Trigger | str = Trigger.SCHEDULE) -> CheckinResult:
    if is_verifying(account["id"]):
        return _verifying_result()
    return _locked(account, lambda fresh: _run(fresh, trigger))


def _coords_for(account: dict) -> tuple[float, float] | None:
    name = account.get("dkdz") or ""
    if buildings.cacheable(name):
        return buildings.resolve(name)
    if account.get("jd") is None or account.get("wd") is None:
        return None
    return float(account["jd"]), float(account["wd"])


def _save_location(account: dict, name: str, coord: tuple[float, float] | None = None) -> None:
    name = (name or "").strip()
    fields: dict = {}
    if name and name != account.get("dkdz"):
        fields["dkdz"] = name
        account["dkdz"] = name
    if coord is not None:
        if buildings.cacheable(name or account.get("dkdz") or ""):
            if account.get("jd") is not None or account.get("wd") is not None:
                fields["jd"] = None
                fields["wd"] = None
                account["jd"] = account["wd"] = None
        elif (account.get("jd"), account.get("wd")) != (coord[0], coord[1]):
            fields["jd"] = coord[0]
            fields["wd"] = coord[1]
            account["jd"], account["wd"] = coord
    if not fields:
        return
    fields["updated_at"] = to_local_iso(local_now(cfg.config.tz))
    db.update_account(account["id"], fields)


def _dklb_for_type(lx) -> str:
    """留校类型使用 LX，其余使用 PA。"""
    return "LX" if str(lx or "") == "2" else "PA"


def _remember_type(account: dict, data: dict) -> None:
    """保存学校返回的打卡类型。"""
    lx = data.get("lx")
    if lx is None or str(lx) == "":
        return
    lx = str(lx)
    if str(account.get("lx") or "") == lx:
        return
    db.update_account(account["id"], {"lx": lx})
    account["lx"] = lx


def _base_verdict(client, dklb: str = "PA") -> dict:
    """补查基准点，获取学校的拒绝原因。"""
    try:
        return buildings.verdict(client, buildings.base(), dklb)
    except ExitUnreachableError:
        raise
    except Exception:  # noqa: BLE001 - 补查失败不覆盖原错误
        return {}


def _determine_location(client, account, dklb: str = "PA") -> tuple[tuple[float, float] | None, dict, str]:
    """返回可用坐标、学校判定及来源。"""
    previous = account.get("dkdz") or "未测"
    try:
        coord, school_name, found, source = buildings.for_student(
            client, account.get("dkdz") or "", dklb)
    except ExitUnreachableError:
        raise
    except Exception as error:  # noqa: BLE001 - 定位失败时补查学校判定
        log_event("checkin.locate_failed", level="warning", account_id=account["id"],
                  detail=scrub_detail(str(error)))
        return None, _base_verdict(client, dklb), "failed"
    if not _location_allowed(found):
        return None, found, source
    if source != "base_accepted":
        _save_location(account, school_name, coord)
    if source == "located":
        log_event("checkin.relocated", level="warning", account_id=account["id"],
                  user_id=account.get("user_id"), building=school_name, previous=previous)
    return coord, found, source


def _jitter_coord(client: ZhxgClient, account: dict,
                  coord: tuple[float, float], dklb: str = "PA") -> tuple[float, float]:
    radius = cfg.config.checkin_jitter_meters
    if radius <= 0:
        return coord
    for _ in range(JITTER_ATTEMPTS):
        point = buildings.scatter(coord, radius)
        try:
            judged = buildings.verdict(client, point, dklb)
        except ExitUnreachableError:
            raise
        except Exception:  # noqa: BLE001 - 失败时使用原坐标
            continue
        if _location_allowed(judged):
            return point
    log_event("checkin.jitter_fallback", level="warning", account_id=account["id"],
              radius_m=radius)
    return coord


def _read_submit_result(client: ZhxgClient, account_id: int,
                       dklb: str = "PA") -> tuple[bool, str | None]:
    try:
        response = client.dk_status(dklb=dklb)
    except Exception as error:  # noqa: BLE001 - 查询失败不代表打卡失败
        log_event("checkin.verify_read_failed", level="warning", account_id=account_id,
                  detail=scrub_detail(str(error)))
        return False, None
    code = str(response.get("code") or "")
    if code != OK_CODE:
        log_event("checkin.verify_read_failed", level="warning", account_id=account_id,
                  upstream_status=code, detail=scrub_detail(response.get("message") or ""))
        return False, None
    data = response.get("data")
    if isinstance(data, dict) and flag_true(data.get("sfydk")):
        return True, _format_dksj(data.get("dksj"))
    return False, None


def _other_coord(account: dict) -> tuple[float, float]:
    """其他类型打卡没有考勤范围，用账号已有坐标或基准点。"""
    coord = _coords_for(account)
    if coord is not None:
        return coord
    coord = buildings.base()
    db.update_account(account["id"], {"jd": coord[0], "wd": coord[1],
                                      "updated_at": to_local_iso(local_now(cfg.config.tz))})
    account["jd"], account["wd"] = coord
    return coord


def _recent_dz(client: ZhxgClient) -> str:
    """取本月最近的有效打卡地点。"""
    try:
        today = to_local_iso(local_now(cfg.config.tz))[:10]
        response = client.month_stats(today)
        if str(response.get("code")) != OK_CODE:
            return ""
        rows = (response.get("data") or {}).get("bykq") or []
        valid = [row for row in rows if isinstance(row, dict) and row.get("dz")
                 and today[:7] + "-01" <= str(row.get("rq") or "") <= today]
        return str(max(valid, key=lambda row: row["rq"])["dz"]) if valid else ""
    except Exception:  # noqa: BLE001 - 历史地点不可用时使用配置值
        return ""


def _submit_other(client: ZhxgClient, account: dict, data: dict,
                  dklb: str, fetched_at: float | None = None) -> tuple[CheckinStatus, str, str | None] | None:
    """其他类型使用已有坐标和历史地点提交。"""
    coord = _other_coord(account)
    radius = cfg.config.checkin_jitter_meters
    jd, wd = buildings.scatter(coord, radius) if radius > 0 else coord
    name = _recent_dz(client) or cfg.config.other_dkdz
    log_event("checkin.other_type", account_id=account["id"], dkdz=name, radius_m=radius)
    return _submit_at(client, account, data, dklb, (jd, wd), name, fetched_at=fetched_at)


def _submit_unrestricted(client: ZhxgClient, account: dict, data: dict,
                         dklb: str, fetched_at: float | None = None) -> tuple[CheckinStatus, str, str | None] | None:
    """不限位置打卡（如请假期间 bxwz=1）：不覆盖原楼栋，直接提交。"""
    coord = _coords_for(account) or buildings.base()
    radius = cfg.config.checkin_jitter_meters
    jd, wd = buildings.scatter(coord, radius) if radius > 0 else coord
    name = account.get("dkdz") or _recent_dz(client) or cfg.config.other_dkdz
    log_event("checkin.unrestricted_location", account_id=account["id"], dklb=dklb, dkdz=name, radius_m=radius)
    return _submit_at(client, account, data, dklb, (jd, wd), name, fetched_at=fetched_at)


def _submit_direct_pa(client: ZhxgClient, account: dict, data: dict,
                      dklb: str, coord: tuple[float, float],
                      fetched_at: float | None = None) -> tuple[CheckinStatus, str, str | None] | None:
    """新版 H5 平安打卡兼容路径：位置预检接口不可用时，使用已保存坐标直接提交。"""
    radius = cfg.config.checkin_jitter_meters
    jd, wd = buildings.scatter(coord, radius) if radius > 0 else coord
    name = account.get("dkdz") or _recent_dz(client) or cfg.config.other_dkdz
    log_event("checkin.pa_direct_submit", level="warning", account_id=account["id"],
              dkdz=name, radius_m=radius)
    return _submit_at(client, account, data, dklb, (jd, wd), name, fetched_at=fetched_at)


def _relogin_for_checkin(account: dict) -> ZhxgClient:
    try:
        return _login(account, entry=ENTRY_CHECKIN)
    except (LoginPausedError, CasIpFrozenError, RateLimitError, ExitUnreachableError):
        raise
    except Exception as error:
        mark_auth_failure(account["id"], error, str(error))
        raise


def _compute_dwsj(data: dict, fetched_at: float) -> int:
    """按学校返回的 fwqsj 对齐定位时间戳（毫秒），与新版 H5 locatedAt + serverOffset 一致。"""
    raw = data.get("fwqsj")
    try:
        server_ms = float(raw) if raw is not None and raw != "" else 0.0
    except (TypeError, ValueError):
        server_ms = 0.0
    if server_ms > 0:
        elapsed_ms = max(0.0, (time.monotonic() - fetched_at) * 1000.0)
        return round(server_ms + elapsed_ms)
    return int(time.time() * 1000)


def _location_accuracy() -> float:
    return round(random.uniform(12.0, 35.0), 1)


def _refresh_punch_ticket(client: ZhxgClient, dklb: str) -> tuple[dict, float] | None:
    """重新查询 queryKqDkbc 以刷新一次性 dkNonce 和 fwqsj。"""
    try:
        response = client.dk_status(dklb=dklb)
    except Exception:  # noqa: BLE001 - 刷新失败则交由后续报错
        return None
    if str(response.get("code") or "") == OK_CODE and isinstance(response.get("data"), dict):
        return response["data"], time.monotonic()
    return None


def _submit_at(client: ZhxgClient, account: dict, data: dict, dklb: str,
               coord: tuple[float, float], name: str,
               fetched_at: float | None = None) -> tuple[CheckinStatus, str, str | None] | None:
    ticket_data = data
    ticket_at = time.monotonic() if fetched_at is None else fetched_at
    dksf, dkcs = buildings.region_for(coord)
    dwly = "miniprogram" if getattr(client, "login_mode", "h5") == "xcx" else "navigator"
    accuracy = _location_accuracy()

    for attempt in range(2):
        dkbc = str(ticket_data.get("dkbc") or data.get("dkbc") or "")
        dk_nonce = str(ticket_data.get("dkNonce") or "")
        dwsj = _compute_dwsj(ticket_data, ticket_at)
        try:
            result = client.submit_dk(
                jd=coord[0],
                wd=coord[1],
                dkbc=dkbc,
                dkdz=name,
                dk_nonce=dk_nonce,
                dwsj=dwsj,
                accuracy=accuracy,
                dwly=dwly,
                dksf=dksf,
                dkcs=dkcs,
            )
        except (requests.RequestException, TimeoutError, ConnectionError, ExitUnreachableError) as error:
            log_event("checkin.submit_unknown", level="warning", account_id=account["id"],
                      detail=scrub_detail(str(error)))
            return None
        if attempt == 0 and is_auth_expired(result):
            log_event("checkin.submit_relogin", level="warning", account_id=account["id"],
                      upstream_status=str(result.get("code") or result.get("_http_status") or ""))
            client = _relogin_for_checkin(account)
            refreshed = _refresh_punch_ticket(client, dklb)
            if refreshed is not None:
                ticket_data, ticket_at = refreshed
                if flag_true(ticket_data.get("sfydk")):
                    dksj = _format_dksj(ticket_data.get("dksj"))
                    return CheckinStatus.SUCCESS, f"打卡成功（{dksj}）", dksj
            continue
        if (attempt == 0 and str(result.get("code") or "") != OK_CODE
                and _NONCE_REFRESH_HINT in str(result.get("message") or "")):
            log_event("checkin.submit_nonce_refresh", level="warning", account_id=account["id"],
                      dklb=dklb)
            refreshed = _refresh_punch_ticket(client, dklb)
            if refreshed is not None:
                ticket_data, ticket_at = refreshed
                if flag_true(ticket_data.get("sfydk")):
                    dksj = _format_dksj(ticket_data.get("dksj"))
                    return CheckinStatus.SUCCESS, f"打卡成功（{dksj}）", dksj
                if flag_false(ticket_data.get("kdk")):
                    reason = str(ticket_data.get("bkyy") or result.get("message") or "当前不可打卡")
                    return CheckinStatus.FAILED, f"当前不可打卡：{reason}", None
                continue
        break
    if is_transient_error(result):
        raise _UpstreamTransientError(_transient_message(result))
    if str(result.get("code") or "") != OK_CODE:
        raw_message = str(result.get("message") or str(result)[:160])
        if _is_wx_verify_error(raw_message):
            log_event("checkin.wx_verify_required", level="warning", account_id=account["id"],
                      detail=scrub_detail(raw_message))
            raise RuntimeError(f"学校已启用微信小程序校验，需通过微信本人打卡：{raw_message}")
        raise RuntimeError(f"提交失败：{raw_message}")
    confirmed, dksj = _read_submit_result(client, account["id"], dklb)
    if confirmed:
        return CheckinStatus.SUCCESS, f"打卡成功（{dksj}）", dksj
    return None


def _submit(client: ZhxgClient, account: dict, data: dict,
            dklb: str = "PA", fetched_at: float | None = None) -> tuple[CheckinStatus, str, str | None] | None:
    if flag_true(data.get("sfydk")):
        dksj = _format_dksj(data.get("dksj"))
        return CheckinStatus.SKIPPED, f"今日已打卡（{dksj or '—'}）", dksj
    if flag_true(data.get("sfmdk")):
        return CheckinStatus.NO_TASK, "生效期内免打卡，无需打卡", None
    if flag_false(data.get("kdk")) or not flag_true(data.get("kdk")):
        reason = str(data.get("bkyy") or "未知原因")
        if _is_no_task_reason(reason):
            return CheckinStatus.NO_TASK, "无需打卡", None
        if _is_wx_verify_error(reason):
            log_event("checkin.wx_verify_required", level="warning", account_id=account["id"],
                      detail=scrub_detail(reason))
            return CheckinStatus.FAILED, f"学校已启用微信小程序校验，需通过微信本人打卡：{reason}", None
        status = CheckinStatus.WAITING if _outside_checkin_window(data) else CheckinStatus.FAILED
        return status, f"当前不可打卡：{reason}", None

    lx = str(data.get("lx") or account.get("lx") or "")
    if lx == "3":
        return _submit_other(client, account, data, dklb, fetched_at=fetched_at)
    if flag_true(data.get("bxwz")):
        return _submit_unrestricted(client, account, data, dklb, fetched_at=fetched_at)

    cached = _coords_for(account)
    location: dict = {}
    if cached:
        loc_resp = client.check_location(*cached, dklb=dklb)
        if str(loc_resp.get("code") or "") == OK_CODE and isinstance(loc_resp.get("data"), dict):
            location = loc_resp["data"]
    coord = cached if cached and _location_allowed(location) else None
    save_coord = coord
    if coord is None:
        coord, measured, source = _determine_location(client, account, dklb)
        if coord is not None or not location:
            location = measured
        # 不将本次可用的基准点经纬度保存为账号位置。
        save_coord = None if source == "base_accepted" else coord
    _save_location(account, location.get("yxMc") or "", save_coord)
    if coord is None or not _location_allowed(location):
        # 新版 H5 平安打卡（PA）前端已不再预调 jcqqwzsjsfndk；
        # 若该预检接口对 PA 停用（无任何判定返回）且账号已有保存坐标，降级直接提交。
        if dklb == "PA" and cached is not None and not location:
            return _submit_direct_pa(client, account, data, dklb, cached, fetched_at=fetched_at)
        distance = location.get("pcMi")
        message = (f"位置校验未通过：{location.get('msg') or location.get('reason') or '—'}"
                   f"（距 {location.get('yxMc') or '?'} {distance if distance is not None else '?'} 米）")
        if lx == "2":
            message += "；留校学生外出时请在学校 App 申请外出打卡"
        return CheckinStatus.FAILED, message, None

    coord = _jitter_coord(client, account, coord, dklb)
    name = location.get("yxMc") or account.get("dkdz") or ""
    return _submit_at(client, account, data, dklb, coord, name, fetched_at=fetched_at)


def _query_status(client: ZhxgClient, dklb: str = "PA",
                  account: dict | None = None) -> tuple[dict, str]:
    """按班次查询；类型变化时改用新班次，登录态失效或限流直接交给调用方。"""
    response = client.dk_status(dklb=dklb)
    if is_auth_expired(response) or is_transient_error(response):
        return response, dklb
    code = str(response.get("code") or "")
    raw_data = response.get("data")
    data = raw_data if isinstance(raw_data, dict) else {}
    lx = str(data.get("lx") or "")
    if lx and account is not None:
        _remember_type(account, data)
    expected = _dklb_for_type(lx) if lx else dklb
    if expected != dklb:
        # 已确认类型变化：必须用新班次，失败也不回退旧班次。
        return client.dk_status(dklb=expected), expected
    if code not in BUSINESS_CODES:
        alternate = "LX" if dklb == "PA" else "PA"
        fallback = client.dk_status(dklb=alternate)
        fallback_code = str(fallback.get("code") or "")
        # 备用班次的登录失败或限流也要交给调用方，不能退回原响应。
        if fallback_code in BUSINESS_CODES or is_auth_expired(fallback) or is_transient_error(fallback):
            return fallback, alternate
    return response, dklb


def _business_status(account: dict) -> tuple[ZhxgClient, dict, str, str]:
    client = build_client(account)
    dklb = _dklb_for_type(account.get("lx"))

    if not has_fresh_login(account) or not client.token:
        client = _relogin_for_checkin(account)
    response: dict = {}
    for attempt in range(2):
        response, dklb = _query_status(client, dklb, account)
        code = str(response.get("code") or "")
        if code in BUSINESS_CODES:
            raw_data = response.get("data")
            if isinstance(raw_data, dict):
                _remember_type(account, raw_data)
            return client, response, code, dklb
        if not is_auth_expired(response) or attempt == 1:
            break
        # 只有登录态失效（203/2031/401/403/DES-400）才重登，普通 500 或限流不消耗登录次数。
        client = _relogin_for_checkin(account)
    return client, response, str(response.get("code") or ""), dklb


def _settled_today(account: dict, run_at: str) -> bool:
    return (str(account.get("last_run_at") or "")[:10] == run_at[:10]
            and account.get("last_status") in DAY_SETTLED)


def _record(account: dict, run_at: str, trigger: str, status: CheckinStatus,
            message: str, dksj: str | None) -> None:
    message = scrub_detail(message)
    db.add_record(account["id"], run_at, trigger, status, message, dksj)
    fields = {"last_run_at": run_at, "last_status": status, "last_message": message}
    if status == CheckinStatus.FAILED and _settled_today(account, run_at):
        fields = {}
    db.update_account(account["id"], fields)


def _verifying_result() -> CheckinResult:
    return {"status": CheckinStatus.WAITING, "message": "打卡结果确认中，请稍候",
            "dksj": None, "deferred": True}


def _recheck_at(after_seconds: float) -> str:
    return to_local_iso(local_now(cfg.config.tz) + timedelta(seconds=after_seconds))


def _defer_verification(account: dict, run_at: str, trigger: str,
                        dklb: str = "PA") -> CheckinResult:
    db.upsert_verification(account["id"], run_at, trigger,
                           _recheck_at(VERIFY_RECHECK_SEC), run_at, dklb)
    log_event("checkin.verify_deferred", level="warning", account_id=account["id"],
              round=1, due_in=VERIFY_RECHECK_SEC, dklb=dklb)
    return {"status": CheckinStatus.WAITING, "message": "已提交打卡，等待学校确认",
            "dksj": None, "deferred": True}


def resolve_verification(account: AccountRow | dict) -> CheckinResult | None:
    return _locked(account, _resolve_verification_body)


def _resolve_verification_body(account: dict) -> CheckinResult | None:
    task = db.get_verification(account["id"])
    if task is None:
        return None
    run_at = str(task.get("run_at") or "")
    today = to_local_iso(local_now(cfg.config.tz))[:10]
    if run_at[:10] != today:
        db.delete_verification(account["id"])
        log_event("checkin.verify_abandoned", level="warning", account_id=account["id"],
                  run_at=run_at)
        return None

    client = build_client(account)
    if not client.token or not has_fresh_login(account):
        forget_verification(account["id"])
        return None

    detail = ""
    dklb = str(task.get("dklb") or _dklb_for_type(account.get("lx")))
    try:
        response = client.dk_status(dklb=dklb)
    except Exception as error:  # noqa: BLE001 - 查询失败不代表打卡失败
        response, detail = {}, scrub_detail(str(error))
    if is_auth_expired(response):
        # 复核期间若被其他设备顶号（2031）或 token/casual 失效（203/DES-400），补登一次再查
        try:
            client = _login(account, entry=ENTRY_CHECKIN)
            response = client.dk_status(dklb=dklb)
        except Exception as error:  # noqa: BLE001 - 补登失败交由下一轮复核
            detail = scrub_detail(str(error))
    code = str(response.get("code") or "")
    if code and code != OK_CODE:
        detail = scrub_detail(response.get("message") or f"code={code}")
    raw_data = response.get("data")
    data = raw_data if isinstance(raw_data, dict) else {}
    rounds = int(task.get("rounds") or 0) + 1

    if code == OK_CODE and flag_true(data.get("sfydk")):
        dksj = _format_dksj(data.get("dksj"))
        status, message = CheckinStatus.SUCCESS, f"打卡成功（{dksj}）"
    elif rounds >= VERIFY_MAX_ROUNDS:
        dksj = _format_dksj(data.get("dksj"))
        status, message = CheckinStatus.FAILED, "提交返回成功但复核未通过，请手动确认"
    else:
        db.bump_verification(account["id"], _recheck_at(VERIFY_RECHECK_SEC))
        log_event("checkin.verify_deferred", level="warning", account_id=account["id"],
                  round=rounds + 1, due_in=VERIFY_RECHECK_SEC, dklb=dklb, detail=detail)
        return None

    message = scrub_detail(message)
    with db.transaction():
        _record(account, run_at, task["trigger"], status, message, dksj)
        forget_verification(account["id"])
    log_event("checkin.verify_resolved", account_id=account["id"], status=status,
              rounds=rounds, dklb=dklb, detail=detail)
    return {"status": status, "message": message, "dksj": dksj}


def _run(account: AccountRow | dict, trigger: str) -> CheckinResult:
    """提交前遇到出口故障时重试，尝试次数不超过出口总数。"""
    if is_verifying(account["id"]):
        return _verifying_result()
    if trigger == Trigger.SCHEDULE and before_account_start(account, local_now(cfg.config.tz).strftime("%H:%M")):
        return {"status": CheckinStatus.WAITING, "message": "未到时间", "dksj": None, "deferred": True}
    for _ in range(exits.summary()["total"]):
        try:
            return _attempt(account, trigger)
        except ExitUnreachableError as error:
            log_event("checkin.exit_retry", level="warning", account_id=account["id"],
                      detail=scrub_detail(str(error)))
    run_at = to_local_iso(local_now(cfg.config.tz))
    message = "网络出口重试失败，请稍后重试"
    _record(account, run_at, trigger, CheckinStatus.FAILED, message, None)
    return {"status": CheckinStatus.FAILED, "message": message, "dksj": None}


def _outside_checkin_window(data: dict) -> bool:
    reason = str(data.get("bkyy") or "")
    return not flag_true(data.get("kdk")) and any(
        text in reason for text in ("未到", "不在打卡时间", "不在时间段")
    )


def _save_checkin_window(account: dict, data: dict) -> None:
    """首次保存学校时段；时间不符时更新。"""
    if account_checkin_window(account) and not _outside_checkin_window(data):
        return
    window = parse_window(data.get("dksjfw"))
    if not window:
        return
    if (account.get("checkin_start"), account.get("checkin_end")) == window:
        return
    start, end = window
    fields = {"checkin_start": start, "checkin_end": end}
    with db.transaction():
        reset = reset_not_before(account, fields)
        db.update_account(account["id"], fields)
    if reset:
        log_event("account.not_before_reset", account_id=account["id"], not_before=account["not_before"])
    account.update(fields)


def _attempt(account: AccountRow | dict, trigger: str) -> CheckinResult:
    run_at = to_local_iso(local_now(cfg.config.tz))
    status, message, dksj = CheckinStatus.FAILED, "", None

    try:
        # 停用只影响自动调度。
        if trigger != Trigger.MANUAL and not account.get("enabled"):
            raise RuntimeError("账号已停用")

        client, response, code, dklb = _business_status(account)
        status_fetched_at = time.monotonic()
        raw_data = response.get("data")
        data = raw_data if isinstance(raw_data, dict) else {}
        if code == NO_TASK_CODE:
            raw_msg = str(response.get("message") or "").strip()
            if not raw_msg or any(hint in raw_msg for hint in _NO_TASK_HINTS):
                status = CheckinStatus.NO_TASK
                message = "无需打卡"
            elif _is_wx_verify_error(raw_msg):
                log_event("checkin.wx_verify_required", level="warning", account_id=account["id"],
                          detail=scrub_detail(raw_msg))
                status = CheckinStatus.FAILED
                message = f"学校已启用微信小程序校验，需通过微信本人打卡：{raw_msg}"
            elif any(text in raw_msg for text in ("未到", "不在打卡时间", "不在时间段")):
                status = CheckinStatus.WAITING
                message = f"当前不可打卡：{raw_msg}"
            else:
                status = CheckinStatus.FAILED
                message = f"当前不可打卡：{raw_msg}"
        elif is_transient_error(response):
            raise _UpstreamTransientError(_transient_message(response))
        elif code != OK_CODE:
            detail = str(response.get("message") or "").strip() or str(response)[:160]
            raise RuntimeError(f"业务接口返回异常（code={code or '?'}）：{detail}")
        elif raw_data is None:
            persist_state(account["id"], client)
            status = CheckinStatus.NO_TASK
            message = "无需打卡"
        else:
            if data:
                _save_checkin_window(account, data)
            persist_state(account["id"], client)
            outcome = _submit(client, account, data, dklb, fetched_at=status_fetched_at)
            if outcome is None:
                return _defer_verification(account, run_at, trigger, dklb)
            status, message, dksj = outcome
    except ExitUnreachableError:
        raise
    except (LoginPausedError, CasIpFrozenError) as error:
        return _paused_result(error)
    except (RateLimitError, _UpstreamTransientError) as error:
        if trigger == Trigger.SCHEDULE:
            return {"status": CheckinStatus.WAITING, "message": scrub_detail(str(error)), "dksj": None,
                    "deferred": True}
        message = (f"学校接口限流或繁忙：{error}" if isinstance(error, _UpstreamTransientError)
                   else str(error))
    except Exception as error:  # noqa: BLE001 - 打卡失败要落库并展示，不能中断整轮调度
        message = str(error)

    message = scrub_detail(message)
    _record(account, run_at, trigger, status, message, dksj)
    return {"status": status, "message": message, "dksj": dksj}

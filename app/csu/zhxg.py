"""智慧学工（zhxg.csu.edu.cn）：适配新版 H5 与微信小程序双通道登录及业务接口。

- H5 通道（默认，与小程序入口页 pages/launch/index 加载的 znzhxgpt_h5 一致）：
  CAS -> caslogin_h5.jsp -> /znzhxgpt/basesys/rbac-yh/login-other
- 小程序通道（与 pages/auth/index 一致，需在配置中启用 CSU_DK_LOGIN_MODE=xcx）：
  CAS -> caslogin_xcx.jsp -> RSA-2048 postencrypt -> /znzhxgpt/basesys/rbac-yh/loginH5
- 业务请求体走 DES-ECB（postDes），并识别 203 / 2031 / DES-400 登录失效与 205 / 429 / 503 限流。
"""
from __future__ import annotations

import http.cookiejar
import json
import re
import time
from collections.abc import Callable
from urllib.parse import parse_qsl, quote, urlsplit

import requests

from .. import config as cfg
from .. import exits
from ..errors import ExitUnreachableError
from .cas import UA, cas_login
from .des import des_encrypt, generate_casual, rsa_encrypt

ORIGIN = "https://zhxg.csu.edu.cn"
CAS_CALLBACK = f"{ORIGIN}/fdcwonsun/caslogin_h5.jsp"
CAS_XCX_CALLBACK = f"{ORIGIN}/fdcwonsun/caslogin_xcx.jsp"
API_SYS = f"{ORIGIN}/znzhxgpt/basesys"
API_QXJ = f"{ORIGIN}/znzhxgpt/qxj"
APP_CODE = "znzhxgpt"

LOGIN_MODE_H5 = "h5"
LOGIN_MODE_XCX = "xcx"
LOGIN_MODES = frozenset({LOGIN_MODE_H5, LOGIN_MODE_XCX})

# 203: token 失效；2031: 账号已在其他设备登录；401/403: 网关未授权
AUTH_CODES = frozenset({"203", "2031", "401", "403"})
# 某些接口登录失效时可能返回非标准 code 但携带明确未登录提示（如 2026-12 实测的“未登陆”）
AUTH_MESSAGES = frozenset({"未登陆", "未登录", "请先登录", "登录已失效", "token失效", "token已失效"})
# 205: 请求过于频繁；429: 操作太频繁；503: 系统繁忙
TRANSIENT_CODES = frozenset({"205", "429", "503"})

_JS_VAR_RE = re.compile(r"\b(?:var|let|const)\s+(uid|lzc|number)\s*=\s*['\"]([^'\"]*)['\"]")
_OBJ_FIELD_RE = re.compile(r"['\"]?(number|uid|lzc)['\"]?\s*:\s*['\"]([^'\"]+)['\"]")
_REDIRECT_URL_RE = re.compile(
    r"(?:location(?:\.href)?\s*=|location\.replace\(|url\s*[:=])\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)


class ZhxgError(Exception):
    pass


def flag_true(value: object) -> bool:
    """与前端一致的布尔标记判定：1 / '1' / True 为真，'0' / 0 / False / None 为假。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true"}
    return False


def flag_false(value: object) -> bool:
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value == 0
    if isinstance(value, str):
        return value.strip().lower() in {"0", "false"}
    return False


def is_auth_expired(response: dict | None) -> bool:
    """识别新版 H5 / 小程序的所有登录态失效响应。

    覆盖：
    - 业务码 203（token 失效）、2031（账号在其他设备登录被顶号）、401/403
    - DES 加密请求返回 HTTP 400 且无业务 message（服务端 casual 密钥失效）
    """
    if not isinstance(response, dict):
        return False
    code = str(response.get("code") or "")
    if code in AUTH_CODES:
        return True
    http_status = response.get("_http_status")
    message = str(response.get("message") or "").strip()
    if message.lower() in AUTH_MESSAGES:
        return True
    if http_status == 400 and (response.get("_non_json") or not message):
        return True
    return code == "HTTP 400" and not message


def is_transient_error(response: dict | None) -> bool:
    """识别上游临时限流/繁忙响应（205 / 429 / 503）。"""
    if not isinstance(response, dict):
        return False
    code = str(response.get("code") or "")
    http_status = str(response.get("_http_status") or "")
    return code in TRANSIENT_CODES or http_status in {"429", "503"}


def _extract_url_params(url: str) -> dict[str, str]:
    if not url:
        return {}
    parts = urlsplit(url)
    params = dict(parse_qsl(parts.query, keep_blank_values=True))
    if "?" in parts.fragment:
        _, frag_query = parts.fragment.split("?", 1)
        for key, value in parse_qsl(frag_query, keep_blank_values=True):
            params.setdefault(key, value)
    return params


def extract_callback_params(html: str, url: str = "") -> dict[str, str]:
    """从 CAS 回调落地页或最终重定向 URL 中提取 uid / lzc / number。"""
    params: dict[str, str] = {}
    for key, value in _extract_url_params(url).items():
        if key in {"uid", "lzc", "number"} and value:
            params[key] = value
    text = str(html or "")
    for match in _JS_VAR_RE.finditer(text):
        key, value = match.group(1), match.group(2)
        if value and key not in params:
            params[key] = value
    for match in _REDIRECT_URL_RE.finditer(text):
        for key, value in _extract_url_params(match.group(1)).items():
            if key in {"uid", "lzc", "number"} and value and key not in params:
                params[key] = value
    for match in _OBJ_FIELD_RE.finditer(text):
        key, value = match.group(1), match.group(2)
        if value and key not in params:
            params[key] = value
    return params


def dump_cookies(session: requests.Session) -> str:
    return json.dumps([
        {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain,
            "path": cookie.path or "/",
            "secure": bool(cookie.secure),
            "expires": cookie.expires,
        }
        for cookie in session.cookies
    ])


def load_cookies(session: requests.Session, raw: str | None) -> None:
    """忽略无效 Cookie 数据。"""
    if not raw:
        return
    try:
        items = json.loads(raw)
    except ValueError:
        return
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        domain = str(item.get("domain") or "")
        session.cookies.set_cookie(http.cookiejar.Cookie(
            version=0,
            name=str(item["name"]),
            value=str(item.get("value") or ""),
            port=None,
            port_specified=False,
            domain=domain,
            domain_specified=bool(domain),
            domain_initial_dot=domain.startswith("."),
            path=str(item.get("path") or "/"),
            path_specified=True,
            secure=bool(item.get("secure")),
            expires=item.get("expires"),
            discard=item.get("expires") is None,
            comment=None,
            comment_url=None,
            rest={},
            rfc2109=False,
        ))


def new_session(proxy: str | None = None) -> requests.Session:
    if proxy is None:
        proxy = exits.current()
    if not proxy:
        raise ExitUnreachableError()
    session = requests.Session()
    session.trust_env = False
    session.csu_exit = proxy
    session.proxies.update({"http": proxy, "https": proxy})
    return session


class ZhxgClient:
    def __init__(self, session: requests.Session | None = None, casual: str | None = None,
                 token: str | None = None, cookies: str | None = None,
                 login_mode: str | None = None):
        self.session = session or new_session()
        self.exit = self.session.csu_exit if hasattr(self.session, "csu_exit") else exits.current()
        if cookies:
            load_cookies(self.session, cookies)
        self.casual = casual or generate_casual(16)
        self.token = token or None
        mode = (login_mode or cfg.config.login_mode or LOGIN_MODE_H5).strip().lower()
        self.login_mode = mode if mode in LOGIN_MODES else LOGIN_MODE_H5

    def cookies_json(self) -> str:
        """把会话 cookie 序列化落库（与密码同等待遇，加密存储）。"""
        return dump_cookies(self.session)

    def has_login_cookie(self) -> bool:
        """是否持有可用于免密登录 CAS 的 Cookie。"""
        return any(cookie.name.upper() == "CASTGC" for cookie in self.session.cookies)

    def switch_exit(self, proxy: str | None = None) -> None:
        """保留 Cookie，并用当前可用出口重建网络会话。"""
        cookies = self.cookies_json()
        self.session = new_session(proxy)
        load_cookies(self.session, cookies)
        self.exit = self.session.csu_exit

    def login(self, username: str, password: str | None = None,
              before_password_login: Callable[[], None] | None = None,
              before_password_submit: Callable[[], None] | None = None) -> str:
        callback = CAS_XCX_CALLBACK if self.login_mode == LOGIN_MODE_XCX else CAS_CALLBACK
        try:
            html = cas_login(self.session, username, password, callback,
                             before_password_login=before_password_login,
                             before_password_submit=before_password_submit)
        except requests.exceptions.ConnectionError as error:
            self._fail_exit(error)
            raise
        if self.login_mode == LOGIN_MODE_XCX:
            return self._exchange_xcx_callback(html)
        return self._exchange_callback(html)

    def _fail_exit(self, error: requests.exceptions.ConnectionError) -> None:
        """代理连接失败时冷却出口。"""
        exits.mark_unreachable(self.exit)
        raise ExitUnreachableError() from error

    def _post(self, url: str, **kwargs) -> requests.Response:
        try:
            return self.session.post(url, timeout=20, **kwargs)
        except requests.exceptions.ConnectionError as error:
            self._fail_exit(error)
            raise

    def _exchange_callback(self, html: str, url: str = "") -> str:
        params = extract_callback_params(html, url or getattr(html, "url", ""))
        uid = params.get("uid") or params.get("number")
        lzc = params.get("lzc", "")
        if not uid:
            raise ZhxgError("CAS 回调页未返回 uid（可能是 service 不匹配）")

        response = self._post(
            f"{API_SYS}/rbac-yh/login-other",
            json={
                "tyrzpt": "1",
                "channeld": "1",
                "yhzh": quote(quote(uid), safe=""),
                "lzc": quote(quote(lzc), safe=""),
                "caasual": self.casual,
            },
            headers={
                "user-agent": UA,
                "content-type": "application/json; charset=utf-8",
                "deviceType": "4",
            },
        )
        return self._store_token(response)

    def _exchange_xcx_callback(self, html: str, url: str = "", *, wx_code: str = "") -> str:
        """小程序登录通道：caslogin_xcx.jsp -> RSA-2048 加密提交 /rbac-yh/loginH5。"""
        params = extract_callback_params(html, url or getattr(html, "url", ""))
        number = params.get("number") or params.get("uid")
        if not number:
            raise ZhxgError("CAS 小程序回调页未返回学工号（number/uid）")

        encrypted_body = rsa_encrypt({
            "tyrzpt": "1",
            "channeld": "1",
            "yhzh": number,
            "code": wx_code,
            "caasual": self.casual,
        })
        response = self._post(
            f"{API_SYS}/rbac-yh/loginH5",
            data=encrypted_body,
            headers={
                "user-agent": UA,
                "content-type": "application/json; charset=utf-8",
                "deviceType": "4",
            },
        )
        return self._store_token(response)

    def _store_token(self, response: requests.Response) -> str:
        try:
            data = response.json()
        except ValueError:
            data = {}
        token = (data.get("data") or {}).get("token") if isinstance(data, dict) else None
        if not token:
            raise ZhxgError(f"换取业务 token 失败：{json.dumps(data, ensure_ascii=False)[:200]}")
        self.token = token
        return token

    def _headers(self) -> dict:
        return {
            "user-agent": UA,
            "content-type": "application/json; charset=utf-8",
            "deviceType": "4",
            "Authorization": self.token or "",
            "token": self.token or "",
            "AppCode": APP_CODE,
        }

    def post(self, path: str, payload: dict) -> dict:
        response = self._post(
            f"{API_QXJ}{path}",
            data=des_encrypt(payload, self.casual),
            headers=self._headers(),
        )
        status_code = getattr(response, "status_code", 200)
        try:
            data = response.json()
        except ValueError:
            return {
                "code": f"HTTP {status_code}",
                "message": str(getattr(response, "text", ""))[:200],
                "data": None,
                "_http_status": status_code,
                "_non_json": True,
            }
        if isinstance(data, dict):
            if status_code != 200:
                return {**data, "_http_status": status_code}
            return data
        return {
            "code": f"HTTP {status_code}",
            "message": str(data)[:200],
            "data": None,
            "_http_status": status_code,
            "_non_json": True,
        }

    def dk_status(self, dklb: str = "PA") -> dict:
        return self.post("/qxj-padkglxx/queryKqDkbc", {"paramsData": {"dklb": dklb}})

    def check_location(self, jd: float, wd: float, dklb: str = "PA") -> dict:
        return self.post("/qxj-padkglxx/jcqqwzsjsfndk", {"paramsData": {"jd": jd, "wd": wd, "dklb": dklb}})

    def submit_dk(
        self,
        jd: float,
        wd: float,
        dkbc: str,
        dkdz: str = "",
        smsy: str = "",
        smfj: str = "",
        sfwcdk: int = 0,
        wx_code: str = "",
        *,
        dk_nonce: str = "",
        dwsj: int | None = None,
        accuracy: float | int = 15,
        dwly: str = "",
        dksf: str = "",
        dkcs: str = "",
    ) -> dict:
        # 与 2026-12-29 新版 H5 doDk() 一致：附带防重放票据 dkNonce、服务器对齐定位时间 dwsj 及定位元信息。
        source = dwly or ("miniprogram" if self.login_mode == LOGIN_MODE_XCX else "navigator")
        located_at = int(dwsj) if dwsj is not None else int(time.time() * 1000)
        payload: dict[str, object] = {
            "jd": jd,
            "wd": wd,
            "dkbc": dkbc,
            "dkdz": dkdz,
            "dksf": dksf,
            "dkcs": dkcs,
            "dkNonce": dk_nonce,
            "accuracy": accuracy,
            "dwsj": located_at,
            "dwly": source,
            "wxCode": wx_code,
        }
        if sfwcdk:
            payload["sfwcdk"] = sfwcdk
        if smsy:
            payload["smsy"] = smsy
        if smfj:
            payload["smfj"] = smfj
        return self.post("/qxj-padkglxx/xspadk", payload)

    def month_stats(self, rq: str, dklb: str = "PA") -> dict:
        return self.post("/qxj-padkglxx/queryPadkKqAyListByXh", {"paramsData": {"rq": rq, "dklb": dklb}})

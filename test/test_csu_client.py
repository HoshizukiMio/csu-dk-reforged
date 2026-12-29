"""智慧学工客户端的 Cookie 和出口切换。"""
from __future__ import annotations

import pytest
import requests

from app import config as cfg
from app.csu.zhxg import ZhxgClient, load_cookies, new_session
from app.errors import ExitUnreachableError


def test_cookie_roundtrip():
    client = ZhxgClient()
    client.session.cookies.set("CASTGC", "TGT-1234", domain="ca.csu.edu.cn", path="/authserver")
    client.session.cookies.set("JSESSIONID", "abc", domain="zhxg.csu.edu.cn", path="/")

    raw = client.cookies_json()
    restored = ZhxgClient(cookies=raw)
    assert restored.session.cookies.get("CASTGC", domain="ca.csu.edu.cn") == "TGT-1234"
    assert restored.session.cookies.get("JSESSIONID", domain="zhxg.csu.edu.cn") == "abc"


def test_cookie_domains_do_not_leak():
    client = ZhxgClient()
    client.session.cookies.set("CASTGC", "TGT-1234", domain="ca.csu.edu.cn", path="/")
    restored = ZhxgClient(cookies=client.cookies_json())
    prepared = restored.session.prepare_request(__import__("requests").Request("GET", "https://zhxg.csu.edu.cn/"))
    assert "CASTGC" not in restored.session.cookies.get_dict(domain="zhxg.csu.edu.cn")
    assert prepared.headers.get("cookie", "").find("CASTGC") == -1


def test_invalid_cookie_data_is_ignored():
    session = __import__("requests").Session()
    load_cookies(session, '{"CASTGC": "x"}')
    assert session.cookies.get("CASTGC") is None
    load_cookies(session, "not json")
    assert session.cookies.get("CASTGC") is None


def test_switch_exit_preserves_cookies_and_rebuilds_proxies(monkeypatch):
    client = ZhxgClient()
    original = client.session
    client.session.cookies.set("CASTGC", "TGT-1234", domain="ca.csu.edu.cn", path="/authserver")
    monkeypatch.setattr("app.exits.current", lambda: "http://fallback:1091")

    client.switch_exit("http://fallback:1091")

    assert client.session is not original
    assert client.exit == "http://fallback:1091"
    assert client.session.proxies == {
        "http": "http://fallback:1091", "https": "http://fallback:1091",
    }
    assert client.session.cookies.get("CASTGC", domain="ca.csu.edu.cn") == "TGT-1234"


@pytest.mark.parametrize("stage", ["cas", "token", "business"])
def test_connection_failure_on_proxy_exit_cools_it_down(monkeypatch, stage):
    from app import exits

    monkeypatch.setattr(cfg, "config", cfg.config.model_copy(
        update={"outbound_proxies": ("http://127.0.0.1:1092",)}))
    exits.reset()
    client = ZhxgClient()
    error = requests.exceptions.ConnectionError("connection reset: /cas?ticket=private-ticket&token=private-token")
    events = []
    monkeypatch.setattr(exits, "log_event", lambda event, **fields: events.append((event, fields)))

    def disconnect(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(client.session, "request", disconnect)
    operations = {
        "cas": lambda: client.login("test-student", "test-password"),
        "token": lambda: client._exchange_callback("var uid = 'test-student';"),
        "business": client.dk_status,
    }
    with pytest.raises(ExitUnreachableError) as caught:
        operations[stage]()

    assert caught.value.__cause__ is error
    assert exits.summary() == {"healthy": 0, "total": 1}
    assert exits.current() == "http://127.0.0.1:1092"
    assert [event for event, _fields in events] == ["exit.unreachable"]
    for secret in ("private-ticket", "private-token"):
        assert secret not in str(caught.value)
        assert secret not in str(events)


def test_missing_proxy_prevents_session_creation(monkeypatch):
    from app import exits
    from app.errors import AppError

    monkeypatch.setattr(cfg, "config", cfg.config.model_copy(update={"outbound_proxies": ()}))
    exits.reset()
    with pytest.raises(AppError, match="未配置校园网代理"):
        ZhxgClient()
    with pytest.raises(ExitUnreachableError):
        new_session("")


def test_session_uses_configured_proxy_despite_environment(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://untrusted:9999")
    monkeypatch.setenv("NO_PROXY", "*")
    session = new_session("http://127.0.0.1:1091")
    settings = session.merge_environment_settings("https://ca.csu.edu.cn/", {}, False, True, None)
    assert session.trust_env is False
    assert settings["proxies"] == {
        "http": "http://127.0.0.1:1091", "https": "http://127.0.0.1:1091",
    }


def test_extract_callback_params_supports_vars_urls_and_postmessage():
    from app.csu.zhxg import extract_callback_params

    assert extract_callback_params("var uid = 'u1'; var lzc = 'l1';") == {"uid": "u1", "lzc": "l1"}
    assert extract_callback_params(
        "<html></html>",
        "https://zhxg.csu.edu.cn/znzhxgpt_h5/?uid=u2&lzc=l2#/pages/login/myindex",
    ) == {"uid": "u2", "lzc": "l2"}
    assert extract_callback_params(
        "<html><script>location.replace('/znzhxgpt_h5/#/pages/login/myindex?uid=u3&lzc=l3');</script></html>",
    ) == {"uid": "u3", "lzc": "l3"}
    assert extract_callback_params(
        "wx.miniProgram.postMessage({ data: { number: '255000001' } });",
    ) == {"number": "255000001"}


def test_h5_login_accepts_redirect_url_landing(monkeypatch):
    from types import SimpleNamespace

    from app.csu.cas import CasLanding
    from app.csu.zhxg import API_SYS, CAS_CALLBACK

    client = ZhxgClient(login_mode="h5")
    captured = {}

    def fake_cas(_session, _u, _p, service, **_kwargs):
        captured["service"] = service
        return CasLanding(
            "<html>index</html>",
            "https://zhxg.csu.edu.cn/znzhxgpt_h5/?uid=abc&lzc=xyz#/pages/login/myindex",
        )

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["json"] = kwargs.get("json")
        return SimpleNamespace(json=lambda: {"code": "200", "data": {"token": "h5-tok"}})

    monkeypatch.setattr("app.csu.zhxg.cas_login", fake_cas)
    monkeypatch.setattr(client, "_post", fake_post)

    assert client.login("255000001", "pw") == "h5-tok"
    assert captured["service"] == CAS_CALLBACK
    assert captured["url"] == f"{API_SYS}/rbac-yh/login-other"
    assert captured["json"]["yhzh"] == "abc"
    assert captured["json"]["lzc"] == "xyz"


def test_xcx_login_uses_caslogin_xcx_and_rsa_login_h5(monkeypatch):
    import base64
    from types import SimpleNamespace

    from app.csu.cas import CasLanding
    from app.csu.zhxg import API_SYS, CAS_XCX_CALLBACK

    client = ZhxgClient(login_mode="xcx")
    captured = {}

    def fake_cas(_session, _u, _p, service, **_kwargs):
        captured["service"] = service
        return CasLanding(
            "<html><script>wx.miniProgram.postMessage({data:{number:'255000001'}})</script></html>",
            CAS_XCX_CALLBACK,
        )

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["data"] = kwargs.get("data")
        return SimpleNamespace(json=lambda: {"code": "200", "data": {"token": "xcx-tok"}})

    monkeypatch.setattr("app.csu.zhxg.cas_login", fake_cas)
    monkeypatch.setattr(client, "_post", fake_post)

    assert client.login("255000001", "pw") == "xcx-tok"
    assert captured["service"] == CAS_XCX_CALLBACK
    assert captured["url"] == f"{API_SYS}/rbac-yh/loginH5"
    assert len(base64.b64decode(captured["data"])) == 256


def test_submit_dk_sends_dec29_h5_payload(monkeypatch):
    import json
    from types import SimpleNamespace

    from app.csu.des import des_decrypt

    client = ZhxgClient(casual="AbCdEf12GhIjKl34", token="tok")
    xcx_client = ZhxgClient(casual="AbCdEf12GhIjKl34", token="tok", login_mode="xcx")
    sent = []

    def fake_post(url, **kwargs):
        sent.append((url, json.loads(des_decrypt(kwargs["data"], client.casual))))
        return SimpleNamespace(status_code=200, json=lambda: {"code": "200", "data": None})

    monkeypatch.setattr(client, "_post", fake_post)
    monkeypatch.setattr(xcx_client, "_post", fake_post)

    client.submit_dk(
        112.93, 28.15, "校内住宿打卡", "升华8栋",
        dk_nonce="nonce-abc", dwsj=1798554561202, accuracy=18.5,
        dksf="湖南省", dkcs="长沙市岳麓区",
    )
    xcx_client.submit_dk(
        112.93, 28.15, "留校打卡", "中南大学", sfwcdk=1,
        dk_nonce="nonce-xyz", dwsj=1798554562000, accuracy=20,
    )

    assert sent[0][1] == {
        "jd": 112.93,
        "wd": 28.15,
        "dkbc": "校内住宿打卡",
        "dkdz": "升华8栋",
        "dksf": "湖南省",
        "dkcs": "长沙市岳麓区",
        "dkNonce": "nonce-abc",
        "accuracy": 18.5,
        "dwsj": 1798554561202,
        "dwly": "navigator",
        "wxCode": "",
    }
    assert sent[1][1] == {
        "jd": 112.93,
        "wd": 28.15,
        "dkbc": "留校打卡",
        "dkdz": "中南大学",
        "dksf": "",
        "dkcs": "",
        "dkNonce": "nonce-xyz",
        "accuracy": 20,
        "dwsj": 1798554562000,
        "dwly": "miniprogram",
        "wxCode": "",
        "sfwcdk": 1,
    }


def test_auth_expired_and_transient_error_classification():
    from app.csu.zhxg import flag_false, flag_true, is_auth_expired, is_transient_error

    for code in ("203", 203, "2031", 2031, "401", "403"):
        assert is_auth_expired({"code": code, "message": "失效"}) is True
    assert is_auth_expired({"code": "500", "message": "未登陆"}) is True
    assert is_auth_expired({"code": "400", "message": "", "_http_status": 400}) is True
    assert is_auth_expired({"code": "HTTP 400", "message": "Bad Request", "_http_status": 400, "_non_json": True})
    assert is_auth_expired({"code": "400", "message": "参数非法", "_http_status": 400}) is False
    assert is_auth_expired({"code": "500", "message": "服务异常"}) is False

    for code in ("205", 205, "429", "503"):
        assert is_transient_error({"code": code}) is True
    assert is_transient_error({"code": "HTTP 429", "_http_status": 429}) is True
    assert is_transient_error({"code": "200"}) is False

    for truthy in (True, 1, "1", "true", "TRUE"):
        assert flag_true(truthy) is True and flag_false(truthy) is False
    for falsy in (False, 0, "0", "false", "FALSE"):
        assert flag_true(falsy) is False and flag_false(falsy) is True
    assert flag_true(None) is False and flag_true("") is False

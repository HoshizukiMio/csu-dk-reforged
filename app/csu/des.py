"""请求体加密：与学校前端 626d / 5824 一致。

- DES-ECB(JSON, casual[:8]) 的 hex（用于 postDes，如 qxj-padkglxx 接口）。
  JSON 必须用 ensure_ascii=False：JS 的 JSON.stringify 直接输出 UTF-8，
  Python 默认会把中文转成 \\uXXXX，密文就对不上了（dkbc/dkdz 里就是中文）。
- RSA-2048 PKCS#1 v1.5(JSON) 的 base64（用于 postencrypt，如小程序 loginH5 / silentLogin）。
"""
from __future__ import annotations

import base64
import json
import secrets
import string

from Crypto.Cipher import DES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad

_CASUAL_CHARS = string.ascii_uppercase + string.ascii_lowercase + string.digits

# 智慧学工小程序（common/vendor.js 626d）与 H5（chunk-f09fb068 5824）共用的 postencrypt 公钥
ZHXG_RSA_PUBLIC_KEY = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtANTHxdRrmg+pSJSO8gY"
    "kbROiujn6MNE/0SlS/LQfT0yNCPVJHgMlqOcbZ79U7CH0Fz4nM8UZUqmMelcMc+7"
    "rJ97Z6FJhyWW5iJHEPZN7RVPeTP9GT9fsSE1svTrNiBaz7rmvrEJ5vCr5icjYbV2"
    "A6yh44+sbb6bVre3kAPUWax7dxAqcGtyFnyvMEG/Xk+k/IhCh6VDjfyFw/yQennQ"
    "ntfYTlXuZMgZQzTNpN+TcSlynPT5k7U6oxFcCJSELou59s6LdxtCx+1iqaPXLZvS"
    "cRCPD6l54ut5xiCmUlmOEBXzMEww1fwQbLwHiIyXyt/JKJ1TbemLjIpd739ZJRdi"
    "bwIDAQAB"
)


def des_encrypt(payload: object, key: str) -> str:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    cipher = DES.new(key.encode()[:8], DES.MODE_ECB)
    return cipher.encrypt(pad(body, DES.block_size)).hex()


def des_decrypt(ciphertext_hex: str, key: str) -> str:
    cipher = DES.new(key.encode()[:8], DES.MODE_ECB)
    plain = unpad(cipher.decrypt(bytes.fromhex(ciphertext_hex)), DES.block_size)
    return plain.decode("utf-8")


def rsa_encrypt(payload: object, public_key: str = ZHXG_RSA_PUBLIC_KEY) -> str:
    """与学校前端 JSEncrypt.encrypt(JSON.stringify(payload)) 保持一致。"""
    raw = (
        payload.encode("utf-8")
        if isinstance(payload, str)
        else json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )
    key_material = public_key.strip()
    key = RSA.import_key(
        key_material if "BEGIN PUBLIC KEY" in key_material else base64.b64decode(key_material)
    )
    encrypted = PKCS1_v1_5.new(key).encrypt(raw)
    return base64.b64encode(encrypted).decode("ascii")


def generate_casual(length: int = 16) -> str:
    return "".join(secrets.choice(_CASUAL_CHARS) for _ in range(length))

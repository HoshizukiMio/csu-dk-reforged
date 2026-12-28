"""请求体加密（DES-ECB 与 RSA-2048 PKCS#1 v1.5）。"""
from __future__ import annotations

import base64
import json

from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA

from app.csu.des import ZHXG_RSA_PUBLIC_KEY, des_decrypt, des_encrypt, generate_casual, rsa_encrypt

KEY = "AbCdEf12GhIjKl34"


def test_matches_school_frontend_ascii():
    assert des_encrypt({"paramsData": {"dklb": "PA"}}, KEY) == (
        "e916c32361d768b4419e6210fb78f37c8ede7a4ae0044cb07885c83c2e235d5e"
    )


def test_matches_school_frontend_with_chinese():
    payload = {"jd": 112.936833, "wd": 28.157238, "dkbc": "校内住宿打卡", "dkdz": "升华8栋"}
    assert des_encrypt(payload, KEY) == (
        "b2d338abd6d415e401d7534aafe8d8988ce328368780f0a1fde99a39df036ce1"
        "9e81bf8953ca23f042b54c447d6a889b747d9e46c8d30a15e2854be503d1981"
        "070c4300b2f54259ec9324f9a46bc76375bdc6ec152d5c8c6"
    )


def test_des_decrypt_roundtrip():
    payload = {"jd": 112.936833, "wd": 28.157238, "dkbc": "校内住宿打卡", "dkdz": "升华8栋"}
    ciphertext = des_encrypt(payload, KEY)
    assert json.loads(des_decrypt(ciphertext, KEY)) == payload


def test_key_only_uses_first_8_bytes():
    assert des_encrypt({"a": 1}, "12345678zzzzzzzz") == des_encrypt({"a": 1}, "12345678")


def test_casual_is_16_alnum():
    value = generate_casual()
    assert len(value) == 16
    assert value.isalnum()
    assert len(generate_casual(8)) == 8


def test_rsa_encrypt_matches_school_public_key_size():
    payload = {"tyrzpt": "1", "channeld": "1", "yhzh": "255000001", "code": "", "caasual": KEY}
    encoded = rsa_encrypt(payload, ZHXG_RSA_PUBLIC_KEY)
    raw = base64.b64decode(encoded)
    assert len(raw) == 256  # 2048-bit RSA modulus


def test_rsa_encrypt_roundtrip_with_utf8_json():
    pair = RSA.generate(2048)
    pub_b64 = base64.b64encode(pair.publickey().export_key("DER")).decode("ascii")
    payload = {"yhzh": "255000001", "caasual": KEY, "note": "中文"}
    encoded = rsa_encrypt(payload, pub_b64)
    plain = PKCS1_v1_5.new(pair).decrypt(base64.b64decode(encoded), None)
    assert plain is not None
    assert plain.decode("utf-8") == '{"yhzh":"255000001","caasual":"AbCdEf12GhIjKl34","note":"中文"}'

# coding=utf-8
import asyncio
import base64
import html
import json
import os
import re
import ssl
import sys
import time
import traceback
import warnings
from dataclasses import dataclass
from typing import Any, Dict, Generator, List, Optional, Tuple
from urllib import parse

import requests
from bs4 import BeautifulSoup
from requests.adapters import HTTPAdapter

warnings.filterwarnings("ignore")

MIS_HOME_URL = "https://mis.bjtu.edu.cn/home/"
AA_MODULE_URL = "https://mis.bjtu.edu.cn/module/module/10/"
AA_ORIGIN = "https://aa.bjtu.edu.cn/"
SSO_ORIGIN = "https://sso.bjtu.edu.cn"
SSO_AUTHORIZE_PREFIX = f"{SSO_ORIGIN}/o/authorize/"
SSO_LOGIN_URL = f"{SSO_ORIGIN}/sso/login"
SSO_CAPTCHA_URL = f"{SSO_ORIGIN}/api/captcha/getCaptcha"
ALLOWED_LOGIN_HOSTS = ("sso.bjtu.edu.cn", "mis.bjtu.edu.cn")
SCHOOL_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0"
)
MAX_LOGIN_REDIRECTS = 10
SSO_CAPTCHA_TIMEOUT_SECONDS = 120
MAX_SSO_CAPTCHA_ATTEMPTS = 2

_SSO_ERROR_RE = re.compile(r"var\s+error\s*=\s*(\{.*?\})\s*;\s*(?:\r?\n|$)")
_SSO_SM2_RE = re.compile(r'"sm2"\s*:\s*(\{[^{}]*\})')

# GM/T 0003-2012 SM2 素域椭圆曲线参数
_SM2_P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
_SM2_A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
_SM2_B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
_SM2_N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
_SM2_GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
_SM2_GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
_SM2_G = (_SM2_GX, _SM2_GY)

# GM/T 0004-2012 SM3 初始向量
_SM3_IV = (
    0x7380166F,
    0x4914B2B9,
    0x172442D7,
    0xDA8A0600,
    0xA96F30BC,
    0x163138AA,
    0xE38DEE4D,
    0xB0FB0E4E,
)


class LoginError(Exception):
    """登录流程中的可预期错误，显示给用户时不附带内部堆栈。"""


def extract_login_failure_reason(text: str) -> Optional[str]:
    """从 CAS 登录失败页面提取简洁、可读的失败原因。"""
    plain_text = html.unescape(re.sub(r"<[^>]+>", " ", text or ""))
    plain_text = re.sub(r"\s+", " ", plain_text).strip()

    patterns = [
        (
            r"(?:用户名|用户|账号|学号).{0,12}(?:或|、|/).{0,12}密码.{0,12}"
            r"(?:错误|不正确|无效)",
            "账号或密码错误",
        ),
        (r"密码.{0,10}(?:错误|不正确|无效)", "密码错误"),
        (r"验证码.{0,10}(?:错误|不正确|无效)", "验证码错误"),
        (
            r"(?:用户名|用户|账号|学号).{0,10}(?:不存在|禁用|锁定)",
            "账号不存在或已被禁用",
        ),
    ]
    for pattern, reason in patterns:
        if re.search(pattern, plain_text, flags=re.IGNORECASE):
            return reason

    if re.search(r"(?:invalid credentials|invalid password|incorrect password)", plain_text, re.I):
        return "账号或密码错误"
    return None


def require_redirect_url(response: requests.Response, stage: str) -> str:
    """读取重定向地址，避免把缺失的 Location 拼接成 NoneType 错误。"""
    location = response.headers.get("Location")
    if not location:
        reason = extract_login_failure_reason(response.text)
        if reason:
            raise LoginError(reason)
        raise LoginError(
            f"{stage}失败：服务器未返回登录跳转（HTTP {response.status_code}）"
        )
    return parse.urljoin(response.url, location)


class _SystemTrustHTTPAdapter(HTTPAdapter):
    """使用系统信任库 + certifi 校验证书，解决 mis.bjtu.edu.cn 缺少中间证书的问题。"""

    def __init__(self, ssl_context: ssl.SSLContext, **kwargs):
        self._ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["ssl_context"] = self._ssl_context
        return super().init_poolmanager(
            connections, maxsize, block=block, **pool_kwargs
        )

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        proxy_kwargs["ssl_context"] = self._ssl_context
        return super().proxy_manager_for(proxy, **proxy_kwargs)


# mis.bjtu.edu.cn 服务端未下发该中间证书；Windows 会通过 AIA 自动补链，
# 但 macOS/Linux 的 OpenSSL 不会，导致 CERTIFICATE_VERIFY_FAILED。
# 来源：KMP SchoolTlsTrustManager.kt / DigiCert AIA
# Subject: CN=GeoTrust G2 TLS CN RSA4096 SHA256 2022 CA1, O=DigiCert, Inc., C=US
# Issuer: CN=DigiCert Global Root G2 (2022-12-15 ~ 2032-12-14)
# SHA-256: 05:DC:9E:DC:0F:DD:FA:97:5A:14:32:EF:80:6E:C7:80:07:8B:53:62:AD:45:AF:76:DB:15:C9:07:63:0D:B2:5D
_GEOTRUST_G2_TLS_CN_2022_CA1_PEM = """-----BEGIN CERTIFICATE-----
MIIFxjCCBK6gAwIBAgIQDwa7CTBhSCZ/yhtxwduAfTANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0yMjEyMTUwMDAwMDBaFw0zMjEyMTQyMzU5NTlaMFsxCzAJBgNVBAYTAlVT
MRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjEzMDEGA1UEAxMqR2VvVHJ1c3QgRzIg
VExTIENOIFJTQTQwOTYgU0hBMjU2IDIwMjIgQ0ExMIICIjANBgkqhkiG9w0BAQEF
AAOCAg8AMIICCgKCAgEAn1dxOo4OzYa4O1EJd0nhFI5QB/kXAJTHRI6C1J2Gz86B
Ge9+DD8R4vexG7/QnUvV+5887o+G4enlkDwJV1Pehq4i0n+X6VKIPg5cThCx6/o0
3bUkLWld7slhi3Hli/MaosZZuytdU1uCzQlGpaLB2TiTZbDImiVaykdfwl8V6AXP
0Ab4wIcvPggl4qlwyPsBY6NODbP884BmL1ntdXfzecGst30FnAtm4w+PTo0I1T3F
ITYXaNuIJnKonD1xXaN4Ar/rvcpKpntxVyZQ2T1Lb7vlfYISqNF+1ugpTzKnI1z7
xV7tSqXd2vs6Csy6yFN+QLWwMnGWuQkvrO1m+F7V85S9ECpbqn9qNtKl8gIQ7JeZ
BmBdLroW+4j1PDzBWmSWKB+gvRubVSTuoDR3VCtlI4G/Uh+ObF4UStbhKjr1SNCW
JcrB1oF+wWBl8Bvozm4xflyyGDY47KCP/Fn9X5GHDNLQA9R0zqDKRumipp1UXswF
uzH0I+gOuqSdZSsYID9XSVq6adcJ3rIMAcTuODcrPrJssOFKGFUbmY/VxbxMgYHI
/07Zfdxoa+q0osWpofbMhLPZz9UuJFBCLsjgSckkSU02/4itmLm9e3lt6E/4q9Mc
MCaS8+qrLWKG9wQtviC8zGynEXpxjEQE8WyrfeYKyXwZFCPB4rpTw1joJmGFeLUC
AwEAAaOCAX4wggF6MBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFEFOjmmd
9G4l7HgUHH7XzR2Zz/lrMB8GA1UdIwQYMBaAFE4iVCAYlebjbuYP+vq5Eu0GF485
MA4GA1UdDwEB/wQEAwIBhjAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIw
dAYIKwYBBQUHAQEEaDBmMCMGCCsGAQUFBzABhhdodHRwOi8vb2NzcC5kaWdpY2Vy
dC5jbjA/BggrBgEFBQcwAoYzaHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY24vRGln
aUNlcnRHbG9iYWxSb290RzIuY3J0MEAGA1UdHwQ5MDcwNaAzoDGGL2h0dHA6Ly9j
cmwuZGlnaWNlcnQuY24vRGlnaUNlcnRHbG9iYWxSb290RzIuY3JsMD0GA1UdIAQ2
MDQwCwYJYIZIAYb9bAIBMAcGBWeBDAEBMAgGBmeBDAECATAIBgZngQwBAgIwCAYG
Z4EMAQIDMA0GCSqGSIb3DQEBCwUAA4IBAQAkpDVI+nCKnAEEpDfldytHXUYOr2ys
aGeboE3d1KAN4Gt+eioRvgNdmDKbVFCYY0C6ErIXIvSGXafsprU2dclka/kmH+9U
4q3v5Acx6KwcnEuYLN0QOtrlQ9s3Z4IbIzdYUv8IauXC27a3x99x2WMVxNu1KGJy
0r1Z+Xya1adf9/e1LFj1CGdq9HfQ/HFWP2khzxQZ4u62sOHuZdPgtNidFOhQLC+2
5cNsPgqsaCrGLbSjzni7VN7NhAbTsLhA1oz41vHHB+q4ZzNlC01elmPBOtupe2HM
/lqMA/J/nTxc718THdxpszFllAET1/lFEolnqihpUFPaPjRwU7yZIseS
-----END CERTIFICATE-----
"""


def _build_system_ssl_context() -> ssl.SSLContext:
    """构建保留完整证书链与域名校验的 SSLContext（并补充缺失的 GeoTrust 中间证书）。"""
    context = ssl.create_default_context()
    try:
        import certifi

        context.load_verify_locations(cafile=certifi.where())
    except Exception:
        pass
    context.load_verify_locations(cadata=_GEOTRUST_G2_TLS_CN_2022_CA1_PEM)
    return context


def _rotl32(value: int, bits: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF


def sm3_digest(message: bytes) -> bytes:
    """GM/T 0004-2012 SM3 杂凑实现（纯 Python，无第三方依赖）。"""
    bit_length = len(message) * 8
    padded = bytearray(message)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0)
    padded.extend(bit_length.to_bytes(8, "big"))

    v = list(_SM3_IV)
    for base in range(0, len(padded), 64):
        w = [int.from_bytes(padded[base + i * 4 : base + i * 4 + 4], "big") for i in range(16)]
        for i in range(16, 68):
            x = w[i - 16] ^ w[i - 9] ^ _rotl32(w[i - 3], 15)
            p1 = x ^ _rotl32(x, 15) ^ _rotl32(x, 23)
            w.append((p1 ^ _rotl32(w[i - 13], 7) ^ w[i - 6]) & 0xFFFFFFFF)
        w1 = [w[i] ^ w[i + 4] for i in range(64)]

        a, b, c, d, e, f, g, h = v
        for j in range(64):
            t = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rotl32((_rotl32(a, 12) + e + _rotl32(t, j % 32)) & 0xFFFFFFFF, 7)
            ss2 = ss1 ^ _rotl32(a, 12)
            if j < 16:
                ff = a ^ b ^ c
                gg = e ^ f ^ g
            else:
                ff = (a & b) | (a & c) | (b & c)
                gg = (e & f) | ((~e & 0xFFFFFFFF) & g)
            tt1 = (ff + d + ss2 + w1[j]) & 0xFFFFFFFF
            tt2 = (gg + h + ss1 + w[j]) & 0xFFFFFFFF
            d = c
            c = _rotl32(b, 9)
            b = a
            a = tt1
            h = g
            g = _rotl32(f, 19)
            f = e
            e = tt2 ^ _rotl32(tt2, 9) ^ _rotl32(tt2, 17)

        v = [
            v[0] ^ a,
            v[1] ^ b,
            v[2] ^ c,
            v[3] ^ d,
            v[4] ^ e,
            v[5] ^ f,
            v[6] ^ g,
            v[7] ^ h,
        ]
    return b"".join(word.to_bytes(4, "big") for word in v)


def sm2_kdf(z: bytes, length: int) -> bytes:
    """SM2 密钥派生函数。"""
    output = bytearray()
    counter = 1
    while len(output) < length:
        output.extend(sm3_digest(z + counter.to_bytes(4, "big")))
        counter += 1
    return bytes(output[:length])


def _sm2_is_on_curve(point: Optional[Tuple[int, int]]) -> bool:
    if point is None:
        return False
    x, y = point
    if not (0 <= x < _SM2_P and 0 <= y < _SM2_P):
        return False
    return (y * y) % _SM2_P == (x * x * x + _SM2_A * x + _SM2_B) % _SM2_P


def _sm2_point_add(
    p: Optional[Tuple[int, int]], q: Optional[Tuple[int, int]]
) -> Optional[Tuple[int, int]]:
    if p is None:
        return q
    if q is None:
        return p
    px, py = p
    qx, qy = q
    if px == qx:
        if (py + qy) % _SM2_P == 0:
            return None
        if py == 0:
            return None
        lam = ((3 * px * px + _SM2_A) * pow((2 * py) % _SM2_P, -1, _SM2_P)) % _SM2_P
    else:
        lam = ((qy - py) * pow((qx - px) % _SM2_P, -1, _SM2_P)) % _SM2_P
    rx = (lam * lam - px - qx) % _SM2_P
    ry = (lam * (px - rx) - py) % _SM2_P
    return (rx, ry)


def _sm2_point_mul(point: Tuple[int, int], scalar: int) -> Optional[Tuple[int, int]]:
    result: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = point
    while scalar > 0:
        if scalar & 1:
            result = _sm2_point_add(result, addend)
        addend = _sm2_point_add(addend, addend)
        scalar >>= 1
    return result


def encrypt_sso_password(password: str, public_key_b64: str, scalar: Optional[int] = None) -> str:
    """按 sso.bjtu.edu.cn 的 sm-crypto 格式加密密码：C1C3C2、无 04 前缀、整体 Base64。"""
    key = base64.b64decode(public_key_b64.strip())
    if len(key) != 65 or key[0] != 0x04:
        raise ValueError("不支持的 SM2 公钥格式")
    public_point = (int.from_bytes(key[1:33], "big"), int.from_bytes(key[33:65], "big"))
    if not _sm2_is_on_curve(public_point):
        raise ValueError("SM2 公钥不在曲线上")

    message = password.encode("utf-8")
    for _ in range(8):
        if scalar is not None:
            k = scalar
            if not (0 < k < _SM2_N):
                raise ValueError("SM2 随机数超出范围")
        else:
            k = int.from_bytes(os.urandom(32), "big")
            if not (0 < k < _SM2_N):
                continue

        c1 = _sm2_point_mul(_SM2_G, k)
        shared = _sm2_point_mul(public_point, k)
        if c1 is None or shared is None:
            if scalar is not None:
                break
            continue

        x2 = shared[0].to_bytes(32, "big")
        y2 = shared[1].to_bytes(32, "big")
        mask = sm2_kdf(x2 + y2, len(message))
        if message and not any(mask):
            if scalar is not None:
                break
            continue

        c2 = bytes(m ^ b for m, b in zip(message, mask))
        c3 = sm3_digest(x2 + message + y2)
        cipher = c1[0].to_bytes(32, "big") + c1[1].to_bytes(32, "big") + c3 + c2
        return base64.b64encode(cipher).decode("ascii")

    raise ValueError("SM2 密码加密失败")


def matches_endpoint(url: str, expected: str) -> bool:
    """忽略 query/fragment 和末尾斜杠比较地址是否匹配。"""
    clean_url = (url or "").split("#", 1)[0].split("?", 1)[0].rstrip("/")
    clean_expected = (expected or "").split("#", 1)[0].split("?", 1)[0].rstrip("/")
    return clean_url == clean_expected


def resolve_login_redirect(base_url: str, location: str) -> str:
    """校验登录重定向目标：仅允许 sso.bjtu.edu.cn / mis.bjtu.edu.cn 的 HTTPS 地址。"""
    if not location or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in location):
        raise LoginError("登录跳转地址非法")
    target = parse.urljoin(base_url, location)
    parsed = parse.urlsplit(target)
    if (
        parsed.scheme != "https"
        or parsed.port not in (None, 443)
        or parsed.hostname not in ALLOWED_LOGIN_HOSTS
    ):
        raise LoginError(f"登录跳转到非预期地址：{parsed.scheme}://{parsed.netloc}")
    return target


def parse_sso_login_page(html_text: str) -> Dict[str, Any]:
    """解析统一身份认证 SSO 登录页中的表单字段、SM2 公钥与错误回显。"""
    soup = BeautifulSoup(html_text or "", "html.parser")
    form = soup.find("form", id="loginForm")
    if form is None:
        raise LoginError("统一身份认证页面结构异常：未找到登录表单 #loginForm")

    fields: Dict[str, str] = {}
    for inp in form.find_all("input"):
        name = (inp.get("name") or "").strip()
        inp_type = (inp.get("type") or "").strip().lower()
        if name and inp_type != "checkbox":
            fields[name] = inp.get("value") or ""

    if not fields.get("flowId", "").strip():
        raise LoginError("统一身份认证页面缺少 flowId 字段")
    if "username" not in fields or "password" not in fields:
        raise LoginError("统一身份认证页面缺少账号或密码字段")

    sm2_public_key = ""
    sm2_match = _SSO_SM2_RE.search(html_text or "")
    if sm2_match:
        try:
            sm2_cfg = json.loads(sm2_match.group(1))
        except ValueError:
            sm2_cfg = None
        if isinstance(sm2_cfg, dict) and sm2_cfg.get("enabled") is True:
            raw_key = sm2_cfg.get("publicKey")
            sm2_public_key = raw_key.strip() if isinstance(raw_key, str) else ""
            if not sm2_public_key:
                raise LoginError("统一身份认证页面缺少 SM2 公钥")

    error_info: Optional[Dict[str, Any]] = None
    error_match = _SSO_ERROR_RE.search(html_text or "")
    if error_match:
        try:
            err_json = json.loads(error_match.group(1))
        except ValueError:
            err_json = None
        if isinstance(err_json, dict) and err_json.get("code") is not None:
            try:
                code = int(err_json["code"])
            except (TypeError, ValueError):
                code = None
            if code is not None:
                data = err_json.get("data")
                captcha_type = (
                    data.get("captchaType") if isinstance(data, dict) else None
                )
                if not isinstance(captcha_type, str):
                    captcha_type = None
                msg = err_json.get("msg")
                message = msg.strip() if isinstance(msg, str) else ""
                error_info = {
                    "code": code,
                    "message": message,
                    "captcha_type": captcha_type,
                    "requires_captcha": (41100 <= code <= 41199) or bool(captcha_type),
                    "wrong_credentials": code == 40400,
                }

    return {
        "fields": fields,
        "sm2_public_key": sm2_public_key,
        "error": error_info,
    }


def parse_sso_captcha_response(body_text: str) -> Tuple[str, str]:
    """解析 /api/captcha/getCaptcha 返回，返回 (captcha_id, data_uri)。"""
    try:
        payload = json.loads(body_text or "")
    except ValueError as e:
        raise LoginError(f"登录验证码响应解析失败：{e}")
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        raise LoginError("登录验证码响应缺少 data 字段")
    captcha_id = data.get("captchaId")
    captcha_img = data.get("captchaImg")
    if not isinstance(captcha_id, str) or not captcha_id.strip():
        raise LoginError("登录验证码响应缺少 captchaId")
    if not isinstance(captcha_img, str) or not captcha_img.strip():
        raise LoginError("登录验证码响应缺少 captchaImg")

    raw_img = captcha_img.strip()
    if "base64," in raw_img:
        b64 = raw_img.split("base64,", 1)[1].strip()
    else:
        b64 = raw_img
    try:
        img_bytes = base64.b64decode(b64, validate=False)
    except ValueError as e:
        raise LoginError(f"登录验证码图片解码失败：{e}")
    if not img_bytes:
        raise LoginError("登录验证码图片为空")

    if raw_img.startswith("data:image/"):
        data_uri = raw_img
    elif img_bytes.startswith(b"\xff\xd8"):
        data_uri = f"data:image/jpeg;base64,{b64}"
    elif img_bytes.startswith(b"GIF"):
        data_uri = f"data:image/gif;base64,{b64}"
    else:
        data_uri = f"data:image/png;base64,{b64}"
    return captcha_id.strip(), data_uri


def parse_mis_username(html_text: str) -> Optional[str]:
    """从 MIS 首页提取用户姓名（与 KMP 的 parseMisStudentProfile 选择器一致）。"""
    soup = BeautifulSoup(html_text or "", "html.parser")
    node = soup.select_one(".name_right > h3 > a")
    if node is None:
        return None
    raw_name = node.get_text(strip=True)
    if not raw_name:
        return None
    return raw_name.split("，", 1)[0].split(",", 1)[0].strip() or None


def parse_academic_redirect_url(html_text: str) -> Optional[str]:
    """从 MIS 教务模块页提取跳转到教务系统的 form#redirect action。"""
    soup = BeautifulSoup(html_text or "", "html.parser")
    form = soup.find("form", id="redirect")
    if form is not None:
        action = (form.get("action") or "").strip()
        if action:
            return html.unescape(action)
    match = re.search(
        r'<form[^>]*action=["\'](https://aa\.bjtu\.edu\.cn/[^"\']*)["\']',
        html_text or "",
        re.IGNORECASE,
    )
    if match:
        return html.unescape(match.group(1).strip())
    return None


def _looks_like_login_redirect(url: str) -> bool:
    return bool(
        re.search(
            r"(?:sso\.bjtu\.edu\.cn|cas\.bjtu\.edu\.cn|/(?:auth|login|sso)(?:/|$))",
            url or "",
            re.IGNORECASE,
        )
    )


def qwen_ocr(img: bytes, api_key: str, base_url: str) -> dict:
    """调用阿里云 Qwen OCR 识别验证码图片

    返回 {"success": True, "result": "xx"} 或 {"success": False, "message": "..."}
    base_url 示例: https://dashscope.aliyuncs.com/compatible-mode/v1
    代码会拼成端点在: {base_url}/chat/completions
    """
    b64 = base64.b64encode(img).decode()
    data_url = f"data:image/png;base64,{b64}"
    endpoint = f"{base_url.rstrip('/')}/chat/completions"
    payload = {
        "model": "qwen-vl-ocr",
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "image_url", "image_url": {"url": data_url}},
                    {
                        "type": "text",
                        "text": "图中是一个验证码，只输出图中的两个汉字。这两个字是一个语义连贯、现实中有意义的词语，不是两个无关的字。不要任何其他内容。",
                    },
                ],
            }
        ],
        "temperature": 0.01,
        "max_tokens": 10,
    }
    try:
        resp = requests.post(
            endpoint,
            json=payload,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=5,
        )
        if resp.status_code != 200:
            return {
                "success": False,
                "message": f"Qwen HTTP {resp.status_code}: {resp.text[:200]}",
            }
        data = resp.json()
        content = data["choices"][0]["message"]["content"]
        # 清洗输出：只保留前两个中文字符
        chars = re.findall(r"[一-龥]", content)
        if len(chars) >= 2:
            return {"success": True, "result": "".join(chars[:2])}
        return {"success": False, "message": f"OCR 输出无效: {content[:50]}"}
    except requests.exceptions.Timeout:
        return {"success": False, "message": "Qwen OCR 请求超时"}
    except requests.exceptions.RequestException as e:
        return {"success": False, "message": f"Qwen OCR 网络错误: {e}"}
    except (KeyError, IndexError, json.JSONDecodeError) as e:
        return {"success": False, "message": f"Qwen OCR 响应解析失败: {e}"}


def classify_failure(reason: str) -> str:
    """分类失败原因: captcha_error | quota_zero | other

    分类只用于前端配色，原样系统文本由调用方保留。
    """
    if "验证码" in reason:
        return "captcha_error"
    if "余量" in reason or "无课余量" in reason or "无余量" in reason:
        return "quota_zero"
    return "other"


@dataclass
class CourseConfig:
    """课程配置数据类"""

    qwen_api_key: str
    qwen_base_url: str  # 阿里云兼容 endpoint 的 base URL
    senior_check: bool
    monitor_only: bool
    course_list: List[str]
    username: str
    password: str
    course_type: str
    model_path: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CourseConfig":
        # 验证必需字段
        for key in [
            "qwenApiKey",
            "courseList",
            "seniorCheck",
            "monitorOnly",
            "username",
            "password",
            "courseType",
        ]:
            if key not in data:
                raise ValueError(f"数据中缺少{key}字段")

        return cls(
            qwen_api_key=data["qwenApiKey"],
            qwen_base_url=data.get(
                "qwenBaseUrl",
                "https://dashscope.aliyuncs.com/compatible-mode/v1",
            ),
            course_list=[course.strip() for course in data["courseList"].split(",")],
            senior_check=data["seniorCheck"],
            monitor_only=data["monitorOnly"],
            username=data["username"],
            password=data["password"],
            course_type=data["courseType"],
            model_path=data.get("modelPath", ""),
        )


class CourseGrabber:
    """抢课核心类"""

    BASE_HEADERS = {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
        "user-agent": SCHOOL_USER_AGENT,
    }

    def __init__(self, config: CourseConfig):
        self.config = config
        self.session: requests.Session = requests.Session()
        self.session.mount(
            "https://", _SystemTrustHTTPAdapter(_build_system_ssl_context())
        )
        self.running = True
        self.username = None
        self.cookie = None
        self.last_quotas: Dict[str, int] = {}
        self.manual_captcha_queue: asyncio.Queue = asyncio.Queue()
        self.captcha_mode: str = "course"
        self.sso_captcha_required: bool = False
        self._cross_unavailable_until: float = 0.0

    def _clear_manual_captcha_queue(self) -> None:
        while not self.manual_captcha_queue.empty():
            try:
                self.manual_captcha_queue.get_nowait()
            except asyncio.QueueEmpty:
                break

    async def _wait_for_sso_captcha(
        self, emit, captcha_data_uri: str, prompt_text: str
    ) -> str:
        self._clear_manual_captcha_queue()
        self.captcha_mode = "sso"
        try:
            await emit(
                {
                    "command": "captcha-image",
                    "image": captcha_data_uri,
                    "result": "请输入登录验证码",
                    "process_time": "",
                    "mode": "sso",
                }
            )
            await emit({"command": "登录", "std": prompt_text})
            try:
                answer = await asyncio.wait_for(
                    self.manual_captcha_queue.get(),
                    timeout=SSO_CAPTCHA_TIMEOUT_SECONDS,
                )
            except asyncio.TimeoutError:
                raise LoginError("等待输入登录验证码超时，请重新点击开始登录")
            return answer.strip()
        finally:
            self.captcha_mode = "course"

    async def login(self, send) -> bool:
        """通过统一身份认证（SSO OAuth 授权码 + SM2）登录 MIS 并关联教务系统。"""

        async def emit(msg):
            await send(msg)

        try:
            if not self.config.username.strip() or not self.config.password:
                raise LoginError("账号或密码不能为空")

            self.session.headers.update(self.BASE_HEADERS)

            await emit({"command": "登录", "std": "正在访问统一身份认证..."})
            captcha_attempts = 0
            authenticated = False
            mis_home_html = ""

            while not authenticated:
                response = await asyncio.to_thread(self._get_initial_page, self.session)
                if matches_endpoint(response.url, MIS_HOME_URL):
                    mis_home_html = response.text
                    authenticated = True
                    break

                if not response.url.startswith(SSO_AUTHORIZE_PREFIX):
                    raise LoginError(
                        f"未进入预期统一身份认证页面（HTTP {response.status_code}, URL={response.url}）"
                    )

                login_page_url = response.url
                login_info = await asyncio.to_thread(
                    self._extract_login_info, response.text
                )
                page_error = login_info.get("error")
                if page_error and page_error["requires_captcha"]:
                    self.sso_captcha_required = True

                captcha_id = ""
                captcha_answer = ""
                if self.sso_captcha_required:
                    captcha_attempts += 1
                    if captcha_attempts > MAX_SSO_CAPTCHA_ATTEMPTS:
                        raise LoginError("登录验证码错误次数过多，请重新点击开始登录")
                    captcha_id, captcha_data_uri = await asyncio.to_thread(
                        self._fetch_sso_captcha, self.session, login_page_url
                    )
                    prompt = (
                        "统一身份认证要求输入字母数字验证码，请在右侧输入框填写后点击提交"
                        if captcha_attempts == 1
                        else "登录验证码未通过，已刷新，请重新输入右侧验证码"
                    )
                    captcha_answer = await self._wait_for_sso_captcha(
                        emit, captcha_data_uri, prompt
                    )

                await emit({"command": "登录", "std": "正在登录统一身份认证..."})
                landing = await asyncio.to_thread(
                    self._do_login,
                    self.session,
                    login_page_url,
                    login_info,
                    captcha_id,
                    captcha_answer,
                )

                if 500 <= landing.status_code <= 599:
                    raise LoginError(
                        f"统一身份认证服务异常（HTTP {landing.status_code}）"
                    )

                if landing.url.startswith(SSO_ORIGIN):
                    retry_for_captcha = self._handle_sso_login_error(landing)
                    if retry_for_captcha:
                        self.sso_captcha_required = True
                        if captcha_attempts >= MAX_SSO_CAPTCHA_ATTEMPTS:
                            raise LoginError("登录验证码错误，请重新点击开始登录")
                        continue

                if not matches_endpoint(landing.url, MIS_HOME_URL):
                    # 授权码回调偶尔因 state 过期再走一遍 nsso；只要 SSO 会话已建立，再取一次首页即可落地。
                    landing = await asyncio.to_thread(
                        self._get_initial_page, self.session
                    )
                if not matches_endpoint(landing.url, MIS_HOME_URL):
                    raise LoginError(
                        f"登录后未进入 MIS 首页（HTTP {landing.status_code}, URL={landing.url}）"
                    )
                if not (200 <= landing.status_code <= 299):
                    raise LoginError(
                        f"MIS 首页返回异常状态（HTTP {landing.status_code}）"
                    )

                self.sso_captcha_required = False
                mis_home_html = landing.text
                authenticated = True

            await emit({"command": "登录", "std": "正在进入教务系统..."})
            await asyncio.to_thread(self._handle_redirects, self.session)

            self.username = await asyncio.to_thread(
                self._get_username, self.session, mis_home_html
            )
            await emit({"command": "登录", "std": f"{self.username}, 登录成功!"})
            self.cookie = self.session.cookies.get_dict()
            await emit({"command": "登录", "std": "登录成功"})
            return True
        except LoginError as e:
            await emit({"command": "error", "error": f"登录失败: {e}"})
            return False
        except requests.exceptions.RequestException as e:
            await emit({"command": "error", "error": f"登录失败: 网络请求失败: {str(e)}"})
            return False
        except Exception as e:
            # 遍历到最内层栈帧，给出真正出错的函数名和行号
            tb = e.__traceback__
            deepest = tb
            while tb is not None:
                deepest = tb
                tb = tb.tb_next
            inner_func = deepest.tb_frame.f_code.co_name
            inner_line = deepest.tb_lineno
            await emit({
                "command": "error",
                "error": (
                    f"登录失败: {str(e)} [出错函数: {inner_func}() 第{inner_line}行]\n"
                    f"{traceback.format_exc()}"
                ),
            })
            return False

    def _follow_login_redirects(
        self,
        session: requests.Session,
        start_url: str,
        referer: Optional[str] = None,
    ) -> requests.Response:
        """在 sso.bjtu.edu.cn / mis.bjtu.edu.cn HTTPS 白名单内手动跟随 GET 重定向。"""
        url = start_url
        current_referer = referer
        for _ in range(MAX_LOGIN_REDIRECTS):
            headers = {"Referer": current_referer} if current_referer else None
            response = session.get(url, headers=headers, allow_redirects=False)
            if 500 <= response.status_code <= 599:
                raise LoginError(f"统一身份认证服务异常（HTTP {response.status_code}）")
            if 300 <= response.status_code <= 399:
                location = response.headers.get("Location")
                if not location:
                    raise LoginError(
                        f"登录跳转失败：服务器未返回 Location（HTTP {response.status_code}）"
                    )
                next_url = resolve_login_redirect(response.url, location)
                current_referer = response.url
                url = next_url
                continue
            return response
        raise LoginError("统一身份认证重定向次数过多")

    def _get_initial_page(self, session: requests.Session) -> requests.Response:
        """访问 MIS 首页，跟随跳转进入 SSO 授权页（或复用已有 MIS/SSO 会话）。"""
        return self._follow_login_redirects(
            session, MIS_HOME_URL, referer=MIS_HOME_URL
        )

    def _extract_login_info(self, text: str) -> Dict[str, Any]:
        """提取 SSO 登录页表单字段、SM2 公钥与错误回显。"""
        return parse_sso_login_page(text)

    def _fetch_sso_captcha(
        self, session: requests.Session, login_page_url: str
    ) -> Tuple[str, str]:
        """向 SSO 申请字母数字登录验证码图片。"""
        rnd = int.from_bytes(os.urandom(6), "big") / float(1 << 48)
        response = session.post(
            f"{SSO_CAPTCHA_URL}?rnd={rnd}",
            headers={
                "Referer": login_page_url,
                "Origin": SSO_ORIGIN,
                "X-Requested-With": "XMLHttpRequest",
                "Accept": "application/json, text/javascript, */*; q=0.01",
                "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
            },
            data=b"",
            allow_redirects=False,
        )
        if not (200 <= response.status_code <= 299):
            raise LoginError(f"获取登录验证码失败（HTTP {response.status_code}）")
        return parse_sso_captcha_response(response.text)

    def _handle_sso_login_error(self, response: requests.Response) -> bool:
        """解析 SSO 失败回显页。返回 True 表示需要验证码并重试，否则直接抛出 LoginError。"""
        error_info = None
        try:
            parsed = parse_sso_login_page(response.text)
            error_info = parsed.get("error")
        except LoginError:
            error_info = None

        if error_info:
            if error_info["requires_captcha"]:
                return True
            if error_info["wrong_credentials"]:
                raise LoginError(error_info["message"] or "账号或密码错误")
            if error_info["message"]:
                raise LoginError(error_info["message"])

        reason = extract_login_failure_reason(response.text)
        if reason:
            raise LoginError(reason)
        raise LoginError(f"统一身份认证未通过（HTTP {response.status_code}）")

    def _do_login(
        self,
        session: requests.Session,
        login_page_url: str,
        login_info: Dict[str, Any],
        captcha_id: str = "",
        captcha_answer: str = "",
    ) -> requests.Response:
        """执行 SSO 登录提交（SM2 加密密码，手动校验并跟随授权回调重定向）。"""
        sm2_public_key = login_info.get("sm2_public_key", "")
        if sm2_public_key:
            try:
                password_value = encrypt_sso_password(
                    self.config.password, sm2_public_key
                )
            except ValueError as e:
                raise LoginError(f"密码加密失败：{e}")
        else:
            password_value = self.config.password

        payload = dict(login_info["fields"])
        payload["username"] = self.config.username
        payload["password"] = password_value
        payload["loginType"] = "username_password"
        payload["captcha"] = (
            json.dumps(
                {
                    "captchaId": captcha_id,
                    "captchaValue": captcha_answer.strip(),
                },
                separators=(",", ":"),
            )
            if captcha_id
            else ""
        )

        submitted = session.post(
            SSO_LOGIN_URL,
            data=payload,
            headers={
                "Referer": login_page_url,
                "Origin": SSO_ORIGIN,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            allow_redirects=False,
        )
        if 500 <= submitted.status_code <= 599:
            raise LoginError(f"统一身份认证服务异常（HTTP {submitted.status_code}）")
        if 300 <= submitted.status_code <= 399:
            location = submitted.headers.get("Location")
            if not location:
                raise LoginError(
                    f"登录跳转失败：服务器未返回 Location（HTTP {submitted.status_code}）"
                )
            target = resolve_login_redirect(SSO_LOGIN_URL, location)
            return self._follow_login_redirects(
                session, target, referer=login_page_url
            )
        return submitted

    def _handle_redirects(self, session: requests.Session):
        """通过 MIS 教务模块（module/10）建立教务系统 aa.bjtu.edu.cn 会话。"""
        module_resp = session.get(
            AA_MODULE_URL,
            headers={"Referer": MIS_HOME_URL},
            allow_redirects=True,
        )
        if (
            200 <= module_resp.status_code <= 299
            and module_resp.url.startswith(AA_ORIGIN)
            and not _looks_like_login_redirect(module_resp.url)
        ):
            return

        action = parse_academic_redirect_url(module_resp.text)
        if not action:
            snippet = module_resp.text[:300]
            raise LoginError(
                f"登录后重定向失败：在 mis.bjtu.edu.cn/module/module/10/ 页面未找到教务跳转表单 "
                f"(HTTP {module_resp.status_code}, URL={module_resp.url})，可能未真正登录成功。"
                f"页面片段: {snippet!r}"
            )

        target_url = parse.urljoin(module_resp.url, action)
        if "?" not in target_url:
            target_url = f"{target_url}?"
        if not target_url.startswith(AA_ORIGIN):
            raise LoginError(f"教务跳转地址异常：{target_url}")

        landed = session.get(
            target_url,
            headers={"Referer": AA_MODULE_URL},
            allow_redirects=True,
        )
        if (
            not (200 <= landed.status_code <= 299)
            or not landed.url.startswith(AA_ORIGIN)
            or _looks_like_login_redirect(landed.url)
        ):
            raise LoginError(
                f"进入教务系统失败（HTTP {landed.status_code}, URL={landed.url}）"
            )

    def _get_username(
        self, session: requests.Session, mis_home_html: str = ""
    ) -> str:
        """获取用户名（优先从 MIS 首页解析，失败回退教务页面或占位符）。"""
        mis_name = parse_mis_username(mis_home_html)
        if mis_name:
            return mis_name
        url = "https://aa.bjtu.edu.cn/schoolcensus/schoolcensus/stucensuscard/"
        try:
            response = session.get(
                url,
                headers={"Referer": "https://aa.bjtu.edu.cn/notice/item/"},
                timeout=10,
            )
            matches = re.findall("<small>欢迎您，</small>(.*)\n", response.text)
            if matches:
                return matches[0]
            # URL 已失效（HTTP 404 等）或页面结构变更：回退占位，不阻断主流程
            print(
                f"[警告] 获取用户名失败 (HTTP {response.status_code})，"
                f"URL 可能已失效: {url}。使用占位用户名继续。"
            )
        except requests.exceptions.RequestException as e:
            print(f"[警告] 获取用户名网络异常: {e}。使用占位用户名继续。")
        return "用户"

    async def grab_course(self) -> Dict[str, str]:
        try:
            try:
                async for message in self.fetch_and_handle_data():
                    if not self.running:
                        yield {"command": "stopped", "std": "抢课已停止"}
                        return
                    yield message
            except Exception as e:
                yield {"command": "error", "std": f"单次抢课失败: {str(e)}"}

        except Exception as e:
            yield {"command": "error", "std": f"抢课过程发生错误: {str(e)}"}
            return

    async def submit_course(
        self,
        course_id: str,
        course_name: str = "",
        course_source: Optional[str] = None,
    ):
        """提交选课请求（Qwen OCR + 手动竞速；验证码错误时刷新重试一次）

        course_name 用于 grab-success / grab-failed 消息，让前端定位看板行。
        course_source 用于自动识别模式下按单门课程来源决定是否携带 is_cross=true。
        """
        effective_source = course_source or self.config.course_type
        BASE_HEADERS = {
            "accept": "*/*",
            "origin": "https://aa.bjtu.edu.cn",
            "referer": "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/",
            "authority": "aa.bjtu.edu.cn",
            "x-requested-with": "XMLHttpRequest",
            "accept-language": "zh-CN,zh;q=0.9,en;q=0.8",
            "user-agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36",
        }
        for attempt in range(2):
            # 每次重试都重置 headers，避免上一次 POST 留下的 content-type 污染 GET 请求
            self.session.headers.update(BASE_HEADERS)
            # 清理可能残留的 content-type（来自上一次 POST）
            self.session.headers.pop("content-type", None)

            try:
                # 刷新并获取验证码图片，校验返回内容，失败立即重试（最多 3 次）
                # 不做校验时服务器偶发返回 HTML 错误页/空字节，base64 编码后前端显示损坏图标
                # captcha/refresh 也可能返回空响应(non-JSON)，导致 json() 解析失败
                img = None
                key = None
                for _img_try in range(3):
                    refresh_resp = await asyncio.to_thread(
                        self.session.get,
                        "https://aa.bjtu.edu.cn/captcha/refresh/",
                    )
                    # 校验 refresh 响应：必须 200 + JSON + 含 key
                    try:
                        if (
                            refresh_resp.status_code != 200
                            or len(refresh_resp.content) == 0
                        ):
                            continue
                        key = refresh_resp.json()["key"]
                    except (ValueError, KeyError):
                        continue
                    captcha_img_url = f"https://aa.bjtu.edu.cn/captcha/image/{key}"
                    img_resp = await asyncio.to_thread(
                        self.session.get, captcha_img_url
                    )
                    if (
                        img_resp.status_code == 200
                        and img_resp.headers.get("Content-Type", "").startswith("image/")
                        and len(img_resp.content) > 0
                    ):
                        img = img_resp.content
                        break
                    # 校验失败，立即重试，不 sleep
                if img is None:
                    yield {
                        "command": "抢课",
                        "std": "验证码图片获取失败（服务器限流或会话失效），等待下一轮",
                    }
                    yield {
                        "command": "grab-failed",
                        "course_name": course_name,
                        "time": time.strftime("%H:%M:%S"),
                        "reason_raw": "验证码图片获取失败",
                        "reason_type": "other",
                    }
                    return
                b64 = "data:image/png;base64," + base64.b64encode(img).decode()
                yield {
                    "command": "captcha-image",
                    "image": b64,
                    "result": "识别中...",
                    "process_time": "",
                }

                start_time = time.time()
                result = await self.recognize_captcha_race(img)
                process_time = round((time.time() - start_time) * 1000)

                if not result["success"]:
                    yield {
                        "command": "captcha-image",
                        "image": b64,
                        "result": f"识别失败: {result.get('message', '未知错误')}",
                        "process_time": f"{process_time}ms",
                    }
                    if attempt == 0:
                        yield {
                            "command": "抢课",
                            "std": f"验证码识别失败，刷新重试: {result.get('message', '')}",
                        }
                        continue
                    yield {
                        "command": "抢课",
                        "error": f"验证码识别失败，放弃本轮: {result.get('message', '')}",
                    }
                    yield {
                        "command": "grab-failed",
                        "course_name": course_name,
                        "time": time.strftime("%H:%M:%S"),
                        "reason_raw": f"验证码识别失败: {result.get('message', '未知错误')}",
                        "reason_type": "captcha_error",
                    }
                    return

                answer = result["result"]
                yield {
                    "command": "captcha-image",
                    "image": b64,
                    "result": answer,
                    "process_time": f"{process_time}ms",
                    "source": result.get("source", ""),
                }

                payload_parts = [f"checkboxs={course_id}"]
                if effective_source == "cross":
                    payload_parts.append("is_cross=true")
                payload_parts.append(f"hashkey={key}")
                payload_parts.append(f"answer={parse.quote(answer)}")
                payload = "&".join(payload_parts)
                submit_headers = {
                    "content-type": "application/x-www-form-urlencoded",
                }
                if effective_source == "cross":
                    submit_headers["referer"] = (
                        "https://aa.bjtu.edu.cn/course_selection/courseselecttask/"
                        "selects_action/?action=load&iframe=cross"
                    )
                self.session.headers.update(submit_headers)
                response = await asyncio.to_thread(
                    self.session.post,
                    "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects_action/?action=submit",
                    data=payload,
                    allow_redirects=False,
                )

                self.session.headers.update(
                    {
                        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
                        "cache-control": "max-age=0",
                    }
                )

                response = await asyncio.to_thread(
                    self.session.get,
                    "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/",
                )
                text = response.text
                messages = re.findall(r'message \+= "(.*)<br/>";', text)
                if messages:
                    full_msg = "\n".join(messages)  # 拼接全部，不再只取 messages[0]
                    if "验证码" in full_msg and attempt == 0:
                        yield {
                            "command": "抢课",
                            "std": "验证码错误，刷新重试...",
                        }
                        continue
                    yield {"command": "抢课", "std": full_msg}
                    if "成功" in full_msg:
                        yield {
                            "command": "grab-success",
                            "std": full_msg,
                            "course_name": course_name,
                            "time": time.strftime("%H:%M:%S"),
                        }
                    else:
                        yield {
                            "command": "grab-failed",
                            "course_name": course_name,
                            "time": time.strftime("%H:%M:%S"),
                            "reason_raw": full_msg,
                            "reason_type": classify_failure(full_msg),
                        }
                    return

            except requests.exceptions.RequestException as e:
                if attempt == 0:
                    yield {
                        "command": "抢课",
                        "std": f"网络请求失败，刷新重试: {str(e)}",
                    }
                    continue
                yield {
                    "command": "grab-failed",
                    "course_name": course_name,
                    "time": time.strftime("%H:%M:%S"),
                    "reason_raw": f"网络请求失败: {str(e)}",
                    "reason_type": "other",
                }
                exc_type, exc_value, exc_traceback = sys.exc_info()
                line_no = exc_traceback.tb_lineno
                func_name = exc_traceback.tb_frame.f_code.co_name
                raise Exception(f"{str(e), {line_no}, {func_name}}")

        yield {"command": "抢课", "std": "选课提交多次失败，等待下一轮轮询"}
        yield {
            "command": "grab-failed",
            "course_name": course_name,
            "time": time.strftime("%H:%M:%S"),
            "reason_raw": "选课提交多次失败，未收到系统提示",
            "reason_type": "other",
        }

    async def recognize_captcha_race(self, img: bytes) -> Dict[str, Any]:
        """竞速：Qwen OCR 自动识别 vs 用户手动输入，谁先出用谁

        返回格式：{"success": True, "result": "xx", "source": "手动输入"|"qwen-vl-ocr"}
                 或 {"success": False, "message": "..."}
        """
        # 丢弃前一次可能残留的手动输入
        while not self.manual_captcha_queue.empty():
            try:
                self.manual_captcha_queue.get_nowait()
            except asyncio.QueueEmpty:
                break

        qwen_task = asyncio.create_task(
            asyncio.to_thread(
                qwen_ocr, img, self.config.qwen_api_key, self.config.qwen_base_url
            )
        )
        manual_task = asyncio.create_task(self.manual_captcha_queue.get())

        deadline = time.monotonic() + 5
        pending = {qwen_task, manual_task}

        try:
            while pending and time.monotonic() < deadline:
                done, pending = await asyncio.wait(
                    pending,
                    timeout=(deadline - time.monotonic()),
                    return_when=asyncio.FIRST_COMPLETED,
                )

                if manual_task in done:
                    # 手动结果先到，使用手动
                    qwen_task.cancel()
                    return {
                        "success": True,
                        "result": manual_task.result(),
                        "source": "手动输入",
                    }

                if qwen_task in done:
                    qwen_result = qwen_task.result()
                    if qwen_result["success"]:
                        manual_task.cancel()
                        return {**qwen_result, "source": "qwen-vl-ocr"}
                    # Qwen 失败，继续等手动（如果有剩余时间）

            return {"success": False, "message": "识别超时或失败"}

        finally:
            for t in (qwen_task, manual_task):
                if not t.done():
                    t.cancel()

    async def fetch_and_handle_data(self) -> Generator[Dict[str, Any], None, None]:
        """获取并处理课程数据"""
        try:
            # 获取所有课程数据
            courses = self.get_available_courses()
            if not courses:
                yield {
                    "command": "选课",
                    "error": (
                        f"未获取到符合条件的课程（筛选关键词：{', '.join(self.config.course_list)}，"
                        f"类型：{self.config.course_type}）。请确认选课列表填写正确、"
                        f"且当前处于选课开放时段。"
                    ),
                }
                return

            # 生成状态信息
            yield {
                "command": "选课",
                "std": f"{self.username}, {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                f"待选课程：{', '.join(self.config.course_list)}",
            }

            # 处理已选课程
            finished_courses = []
            available_courses = []

            for course in courses:
                if course["id"] == "已选":
                    finished_courses.append(re.sub(r"\s+", " ", course["name"].strip()))
                else:
                    available_courses.append(course)

            # 发送余量快照给前端面板（不进日志，每轮都发）
            # 含可选课程(selected=False) + 已选课程(selected=True)
            # 已选课程也塞进快照，让用户第一轮就能看到"已选到"，且刚抢到的课在下一轮持续显示不闪现
            snapshot = [
                {
                    "name": re.sub(r"\s+", " ", c["name"].strip()),
                    "quota": int(c["number"]),
                    "selected": False,
                }
                for c in available_courses
            ]
            for fname in finished_courses:
                snapshot.append({"name": fname, "quota": 0, "selected": True})
            yield {"command": "quota-snapshot", "courses": snapshot}

            if len(available_courses) == 0:
                yield {"command": "success", "std": "抢课完成"}
                return

            # 输出已选课程
            if finished_courses:
                yield {
                    "command": "选课",
                    "std": f"已选课程：{', '.join(finished_courses)}",
                }

            # 输出可选课程信息
            course_info = ""
            for course in available_courses:
                course_name = re.sub(r"\s+", " ", course["name"].strip())
                course_info += (
                    f"{course['id']}, {course_name}, "
                    f"{course['teacher']}, {course['number']}\n"
                )
            if course_info:
                yield {"command": "选课", "std": course_info}

            # 检测余量变化：仅当上一轮为 0、本轮 > 0 时通知
            for course in available_courses:
                course_id = course["id"]
                curr = int(course["number"])
                prev = self.last_quotas.get(course_id)
                if prev is not None and prev == 0 and curr > 0:
                    yield {
                        "command": "quota-change",
                        "course": re.sub(r"\s+", " ", course["name"].strip()),
                        "quota": curr,
                    }
                self.last_quotas[course_id] = curr

            # 尝试选课
            source_labels = {
                "required": "必修/限选",
                "restudy": "重修",
                "cross": "跨年级",
                "elective": "任选",
            }
            for course in available_courses:
                if int(course["number"]) > 0:
                    course_name = re.sub(r"\s+", " ", course["name"].strip())
                    source = course.get("source") or self.config.course_type
                    source_tag = f"[{source_labels.get(source, source)}] "
                    yield {
                        "command": "抢课",
                        "std": f"正在抢课，{source_tag}{course_name}, "
                        f"{course['teacher']}, {course['number']}",
                    }

                    # 仅监控模式：不发选课请求，只记录
                    if self.config.monitor_only:
                        yield {
                            "command": "监控",
                            "std": f"检测到余量 {source_tag}{course_name} {course['number']}，监控模式未提交",
                        }
                        continue

                    # 提交选课
                    async for result in self.submit_course(
                        course["id"], course_name, course_source=source
                    ):
                        yield result

        except Exception as e:
            # 保留原始异常信息，不再用模糊的 (msg, {line}, {func}) 覆盖
            raise

    def _parse_course_table(
        self,
        target_table,
        name_column: int,
        number_column: int,
        teacher_column: int,
        source: str,
    ) -> List[Dict[str, str]]:
        courses: List[Dict[str, str]] = []
        min_cols = max(name_column, number_column, teacher_column) + 1
        for row in target_table.find_all("tr"):
            cols = row.find_all("td")
            if len(cols) < min_cols:
                continue

            checkbox_el = cols[0].find("input")
            if not checkbox_el:
                checkbox = cols[0].text.strip()
            elif checkbox_el.has_attr("disabled"):
                checkbox = cols[0].text.strip() or "不可选"
            else:
                checkbox = checkbox_el.get("value", "").strip()

            course = {
                "id": checkbox,
                "name": cols[name_column].text.strip().replace("\n", " "),
                "number": cols[number_column].text.strip(),
                "teacher": cols[teacher_column].text.strip(),
                "source": source,
            }
            if self._check_course_valid(course):
                courses.append(course)
        return courses

    def _fetch_iframe_courses(
        self,
        url: str,
        type_label: str,
        source: str,
    ) -> List[Dict[str, str]]:
        # 未开放时，教务系统会把 iframe 接口 302 到普通选课页。
        # 不跟随重定向，避免把“必修/限选”页面误当成任选/跨年级课表。
        response = self.session.get(url, allow_redirects=False)
        if response.is_redirect:
            target = parse.urljoin(
                response.url, response.headers.get("Location", "")
            )
            if target.rstrip("/") == (
                "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects"
            ):
                raise Exception(
                    f"当前阶段未开放{type_label}：教务系统将{type_label}请求重定向到必修/限选选课页，"
                    f"请等待{type_label}开放后再重试。"
                )
            if re.search(r"/(?:auth|login|sso)(?:/|$)", target, re.I):
                raise Exception("登录会话已失效，请重新登录后再试。")
            raise Exception(
                f"{type_label}页面被重定向到 {target}，当前阶段可能未开放{type_label}。"
            )
        soup = BeautifulSoup(response.text, "html.parser")
        tables = soup.find_all("table")
        if not tables:
            raise Exception(
                f"获取课程列表失败：{source} 课页面未找到表格 "
                f"(URL={url}, HTTP {response.status_code}, "
                f"找到 0 个 table，需要第 0 个)。"
                f"当前阶段可能未开放{type_label}，或{type_label}页面结构已变。"
                f" 页面片段: {response.text[:400]!r}"
            )
        return self._parse_course_table(tables[0], 2, 3, 6, source)

    def _dedupe_courses(self, courses: List[Dict[str, str]]) -> List[Dict[str, str]]:
        deduped: List[Dict[str, str]] = []
        seen_ids = set()
        seen_selected_names = set()
        for course in courses:
            cid = course["id"]
            if cid == "已选":
                norm_name = re.sub(r"\s+", " ", course["name"].strip())
                if norm_name in seen_selected_names:
                    continue
                seen_selected_names.add(norm_name)
                deduped.append(course)
                continue
            if cid and cid.isdigit():
                if cid in seen_ids:
                    continue
                seen_ids.add(cid)
            deduped.append(course)
        return deduped

    def get_available_courses(self) -> List[Dict[str, str]]:
        """获取可选课程列表"""
        try:
            selects_url = (
                "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects/"
            )
            cross_url = "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects_action/?action=load&iframe=cross&page=1&perpage=1000"
            elective_url = "https://aa.bjtu.edu.cn/course_selection/courseselecttask/selects_action/?action=load&iframe=school&page=1&perpage=1000"

            if self.config.course_type == "auto":
                # 自动识别：一次拉取 selects/（同时含必修/限选与重修）+ 跨年级表（若开放）。
                # 每门课各自保留 source，提交时仅对跨年级课程携带 is_cross=true。
                response = self.session.get(selects_url)
                soup = BeautifulSoup(response.text, "html.parser")
                tables = soup.find_all("table")
                if not tables or len(tables) < 2:
                    raise Exception(
                        f"获取课程列表失败：auto 课页面未找到表格 "
                        f"(URL={selects_url}, HTTP {response.status_code}, "
                        f"找到 {len(tables)} 个 table，需要第 1 个)。"
                        f"可能未进入选课阶段或页面结构已变。 页面片段: {response.text[:400]!r}"
                    )
                courses: List[Dict[str, str]] = []
                courses.extend(self._parse_course_table(tables[1], 1, 2, 6, "required"))

                restudy_table = soup.select_one("#restudy table")
                if restudy_table is None and len(tables) >= 3:
                    restudy_table = tables[2]
                if restudy_table is not None:
                    courses.extend(
                        self._parse_course_table(restudy_table, 1, 2, 6, "restudy")
                    )

                now = time.monotonic()
                if now >= getattr(self, "_cross_unavailable_until", 0.0):
                    try:
                        courses.extend(
                            self._fetch_iframe_courses(cross_url, "跨年级选课", "cross")
                        )
                    except Exception as cross_err:
                        err_msg = str(cross_err)
                        if "登录会话已失效" in err_msg:
                            raise
                        # 跨年级未开放时本轮跳过，60 秒后再重试探测，避免每 2 秒无意义请求
                        if "未开放跨年级选课" in err_msg:
                            self._cross_unavailable_until = now + 60.0
                        else:
                            print(f"[警告] 自动模式拉取跨年级课表失败: {err_msg}")
                return self._dedupe_courses(courses)

            if self.config.course_type == "required":
                url = selects_url
                table_id = 1
                target_selector = None
            elif self.config.course_type == "restudy":
                url = selects_url
                table_id = 2
                target_selector = "#restudy table"
            elif self.config.course_type == "cross":
                return self._fetch_iframe_courses(cross_url, "跨年级选课", "cross")
            elif self.config.course_type == "elective":
                return self._fetch_iframe_courses(elective_url, "任选课", "elective")
            else:
                raise Exception("课程类型不正确")

            response = self.session.get(url)
            soup = BeautifulSoup(response.text, "html.parser")
            target_table = soup.select_one(target_selector) if target_selector else None
            tables = soup.find_all("table")
            if target_table is None:
                if not tables or len(tables) < table_id + 1:
                    snippet = response.text[:400]
                    raise Exception(
                        f"获取课程列表失败：{self.config.course_type} 课页面未找到表格 "
                        f"(URL={url}, HTTP {response.status_code}, "
                        f"找到 {len(tables)} 个 table，需要第 {table_id} 个)。"
                        f"可能未进入选课阶段或页面结构已变。 页面片段: {snippet!r}"
                    )
                target_table = tables[table_id]

            return self._parse_course_table(
                target_table, 1, 2, 6, self.config.course_type
            )

        except Exception as e:
            # 保留原始异常信息，不再用模糊的 (msg, {line}, {func}) 覆盖
            raise

    def _check_course_valid(self, course: Dict[str, str]) -> bool:
        """检查课程是否符合选课条件"""
        flag = False
        for key in self.config.course_list:
            if key in course["name"]:
                flag = True

            if (
                (not self.config.senior_check)
                and ("高级" in course["name"])
                and ("高级" not in key)
            ):
                return False

        if not flag:
            return False

        return True

    def stop(self):
        """停止抢课"""
        self.running = False


class WebSocketServer:
    """WebSocket服务器类"""

    def __init__(self, host: str = "localhost", port: int = 8765):
        self.host = host
        self.port = port
        self.grabbers: Dict[str, CourseGrabber] = {}
        self.grab_course_tasks: Dict[str, asyncio.Task] = {}

    async def stop(self):
        """停止服务器"""
        if self.server:
            self.is_running = False
            self.server.close()
            await self.server.wait_closed()
            print("\n服务器已安全关闭")

    async def handle_connection(self, websocket):
        """处理WebSocket连接"""
        client_id = str(id(websocket))

        try:
            async for message in websocket:
                input_data = json.loads(message)
                if input_data.get("command") == "stop":
                    grabber = self.grabbers.get(client_id)
                    if grabber is not None:
                        grabber.stop()
                        if grabber.captcha_mode == "sso" and client_id in self.grab_course_tasks:
                            self.grab_course_tasks[client_id].cancel()
                    await websocket.send(
                        json.dumps({"command": "finished", "std": "任务已停止"})
                    )
                elif input_data.get("command") == "manual-captcha":
                    # 手动输入验证码——根据当前阶段校验登录字母数字码或选课两汉字
                    answer = input_data.get("answer", "").strip()
                    grabber = self.grabbers.get(client_id)
                    if grabber is not None:
                        pattern = (
                            r"[A-Za-z0-9]{1,12}"
                            if grabber.captcha_mode == "sso"
                            else r"[一-龥]{2}"
                        )
                        if re.fullmatch(pattern, answer):
                            grabber.manual_captcha_queue.put_nowait(answer)
                else:
                    if client_id in self.grab_course_tasks:
                        self.grab_course_tasks[client_id].cancel()
                    self.grab_course_tasks[client_id] = asyncio.create_task(
                        self.process_message(websocket, client_id, input_data)
                    )

        except Exception as e:
            print(f"WebSocket错误: {str(e)}")
        finally:
            if client_id in self.grabbers:
                self.grabbers[client_id].stop()
                del self.grabbers[client_id]
            if client_id in self.grab_course_tasks:
                self.grab_course_tasks[client_id].cancel()
                del self.grab_course_tasks[client_id]

    async def process_message(self, websocket, client_id, input_data):
        config = CourseConfig.from_dict(input_data)
        grabber = CourseGrabber(config)
        self.grabbers[client_id] = grabber
        grabber.running = True

        async def _send(msg):
            await websocket.send(json.dumps(msg))
        try:
            login_succeeded = await grabber.login(_send)
        except Exception as e:
            print(f"登录阶段异常: {e}", flush=True)
            login_succeeded = False

        if not login_succeeded:
            grabber.stop()
            if not websocket.closed:
                await websocket.send(
                    json.dumps({"command": "finished", "std": "登录失败，任务已结束"})
                )
            return

        while grabber.running and not websocket.closed:
            async for result in grabber.grab_course():
                await websocket.send(json.dumps(result))
                if result["command"] in ["success", "error", "stopped"]:
                    await websocket.send(
                        json.dumps({"command": "finished", "std": "任务结束"})
                    )
                    return
            await asyncio.sleep(2)

        await websocket.send(json.dumps({"command": "success", "std": "任务结束"}))

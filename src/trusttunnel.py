"""TrustTunnel DEEP_LINK.md 的静态端点格式。这里不发起任何订阅请求。"""

import base64
import binascii
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("TrustTunnel 参数不完整")
    end = offset + (1 << (data[offset] >> 6))
    if end > len(data):
        raise ValueError("TrustTunnel 长度字段损坏")
    return int.from_bytes(bytes([data[offset] & 63]) + data[offset + 1:end], "big"), end


def _leaf_pin(chain: bytes) -> str:
    if len(chain) < 4 or chain[0] != 0x30:
        raise ValueError("TrustTunnel 证书不是 DER 格式")
    length = chain[1]
    start = 2
    if length >= 128:
        count = length - 128
        if count not in (1, 2, 3):
            raise ValueError("TrustTunnel 证书长度错误")
        start += count
        length = int.from_bytes(chain[2:start], "big")
    if length < 64 or start + length > len(chain) or chain[start] != 0x30:
        raise ValueError("TrustTunnel 证书不完整")
    return hashlib.sha256(chain[:start + length]).hexdigest().upper()


def parse_trusttunnel(link: str) -> dict:
    token = link.removeprefix("tt://?")
    if len(token) > 131072 or not re.fullmatch(r"[a-zA-Z0-9_-]+", token):
        raise ValueError("TrustTunnel 链接格式错误")
    try:
        data = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except binascii.Error:
        raise ValueError("TrustTunnel 链接编码错误") from None
    fields: dict[int, bytes] = {}
    addresses = []
    offset = 0
    while offset < len(data):
        tag, offset = _varint(data, offset)
        length, offset = _varint(data, offset)
        if length > len(data) - offset:
            raise ValueError("TrustTunnel 链接内容截断")
        fields[tag] = data[offset:offset + length]
        if tag == 2:
            addresses.append(fields[tag])
        offset += length

    def text(tag: int) -> str:
        try:
            value = fields.get(tag, b"").decode()
        except UnicodeDecodeError:
            raise ValueError("TrustTunnel 文本编码错误") from None
        if any(ord(c) < 32 for c in value):
            raise ValueError("TrustTunnel 字段含控制字符")
        return value

    version = fields.get(0, b"\0")
    number, end = _varint(version, 0)
    if end != len(version) or number > 1:
        raise ValueError("仅支持 TrustTunnel 静态链接 v0/v1")
    if 14 in fields:
        raise ValueError("含动态订阅的 TrustTunnel 链接请改用静态 YAML 导入")
    if not addresses or not all(text(k).strip() for k in (1, 5, 6)):
        raise ValueError("TrustTunnel 缺少地址、主机名或认证信息")
    if fields.get(10) == b"\1" or 11 in fields or 15 in fields:
        raise ValueError("该链接包含 mihomo 无法表达的 TrustTunnel 扩展，请检查服务端设置")
    if len(addresses) != 1:
        raise ValueError("多地址 TrustTunnel 请拆分为单地址节点后导入")
    try:
        target = urlsplit("//" + text(2))
        server = str(ipaddress.ip_address(target.hostname or ""))
        port = target.port
        if not port or target.username is not None or target.path or target.query or target.fragment:
            raise ValueError
    except ValueError:
        raise ValueError("TrustTunnel 端点地址或端口无效") from None
    for key in (4, 7, 10):
        if key in fields and fields[key] not in (b"\0", b"\1"):
            raise ValueError("TrustTunnel 布尔字段无效")
    if fields.get(9, b"\1") not in (b"\1", b"\2"):
        raise ValueError("TrustTunnel 传输方式无效")
    profiles = {0: "chrome", 2: "safari", 3: "firefox"}
    profile = fields.get(16, b"\0")
    if len(profile) != 1 or profile[0] not in profiles:
        raise ValueError("暂不支持该 TrustTunnel TLS 配置")
    h3 = fields.get(9) == b"\2"
    node = {
        "type": "trusttunnel", "name": text(12) or f"trusttunnel-{server}",
        "server": server, "port": port, "username": text(5), "password": text(6),
        "sni": text(3) or text(1), "skip-cert-verify": fields.get(7) == b"\1",
        "udp": True, "health-check": True, "alpn": ["h3" if h3 else "h2"],
    }
    if 16 in fields:
        node["client-fingerprint"] = profiles[profile[0]]
    if 8 in fields:
        node["fingerprint"] = _leaf_pin(fields[8])
        node["skip-cert-verify"] = False
    if h3:
        node.update({"quic": True, "congestion-controller": "bbr", "bbr-profile": "standard"})
    return node

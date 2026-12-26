import ast
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any


BROWSER_CLIENT_FINGERPRINTS = {
    "chrome",
    "firefox",
    "safari",
    "ios",
    "android",
    "edge",
    "360",
    "qq",
    "random",
    "randomized",
}

CERTIFICATE_PIN_PATTERN = re.compile(r"^(?:[A-Fa-f0-9]{64}|(?:[A-Fa-f0-9]{2}:){31}[A-Fa-f0-9]{2})$")
HOP_INTERVAL_RANGE_PATTERN = re.compile(r"^\s*(\d+)\s*-\s*(\d+)\s*$")
INTERNAL_PROXY_FIELD_PREFIX = "_"
BOOL_TRUE_VALUES = {"1", "true", "yes", "on"}
BOOL_FALSE_VALUES = {"0", "false", "no", "off"}
STRICT_PORT_PATTERN = re.compile(r"^[0-9]+$")
BUILTIN_PROXY_NAMES = frozenset({"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"})

PROTOCOL_REQUIRED_FIELDS = {
    "ss": {"name", "type", "server", "port", "cipher", "password"},
    "ssr": {"name", "type", "server", "port", "cipher", "password", "protocol", "obfs"},
    "trojan": {"name", "type", "server", "port", "password"},
    "vmess": {"name", "type", "server", "port", "uuid", "alterId", "cipher"},
    "vless": {"name", "type", "server", "port", "uuid"},
    "hysteria2": {"name", "type", "server", "port", "password"},
    "tuic": {"name", "type", "server", "port", "uuid", "password"},
    "anytls": {"name", "type", "server", "port", "password"},
    "trusttunnel": {"name", "type", "server", "port", "username", "password"},
    "wireguard": {"name", "type", "server", "port", "ip", "private-key", "public-key"},
}


@dataclass
class NormalizationResult:
    proxy: dict[str, Any]
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def find_proxy_cycles(upstream: dict[str, str]) -> list[list[str]]:
    """每个节点只有一个上游。迭代跟踪路径，只返回环上的成员，不包含依赖该环的前缀。"""
    visited = set()
    cycles = []
    for start in upstream:
        path = []
        positions = {}
        name = start
        while name in upstream and name not in visited:
            if name in positions:
                cycles.append(path[positions[name]:])
                break
            positions[name] = len(path)
            path.append(name)
            name = upstream[name]
        visited.update(path)
    return cycles


def parse_strict_port(value: Any, label: str = "端口") -> int:
    """Parse only an integer or an unsigned decimal integer string port."""
    if isinstance(value, bool):
        raise ValueError(f"{label}必须是 1-65535 范围内的十进制整数")
    if isinstance(value, int):
        port = value
    elif isinstance(value, str) and STRICT_PORT_PATTERN.fullmatch(value):
        port = int(value)
    else:
        raise ValueError(f"{label}必须是 1-65535 范围内的十进制整数")
    if not 1 <= port <= 65535:
        raise ValueError(f"{label}必须在 1-65535 范围内")
    return port


def normalize_proxy(proxy: dict[str, Any]) -> NormalizationResult:
    """统一清洗单个节点字段，所有导入、保存、订阅输出都必须复用这里。

    这里不做节点可连通性判断，只修正会导致 mihomo/OpenClash 直接拒绝
    加载的配置形态问题，并保留用户自定义扩展字段。
    """
    normalized = dict(proxy)
    warnings: list[str] = []
    errors: list[str] = []

    if "type" in normalized:
        normalized["type"] = str(normalized["type"]).strip().lower()
        if normalized["type"] == "hy2":
            normalized["type"] = "hysteria2"
            warnings.append("已将协议类型 hy2 规范化为 hysteria2")

    if "name" in normalized:
        normalized["name"] = str(normalized["name"]).strip()
    if "server" in normalized:
        server, server_warning = _normalize_server_address(normalized["server"])
        normalized["server"] = server
        if server_warning:
            warnings.append(server_warning)
    if "port" in normalized:
        try:
            normalized["port"] = parse_strict_port(normalized["port"])
        except ValueError:
            # Keep the original value for validate_proxy_fields to report the
            # canonical error once; never coerce an invalid port.
            pass

    if normalized.get("type") == "hysteria2" and "hop-interval" in normalized:
        hop_interval = _normalize_hysteria2_hop_interval(normalized.get("hop-interval"))
        if hop_interval is None:
            normalized.pop("hop-interval", None)
            warnings.append("已移除无法解析为正整数秒的 hop-interval")
        else:
            normalized["hop-interval"] = hop_interval

    if "ech-opts" in normalized:
        ech_opts, ech_warning = _normalize_ech_opts(normalized.get("ech-opts"))
        if ech_opts is None:
            normalized.pop("ech-opts", None)
        else:
            normalized["ech-opts"] = ech_opts
        if ech_warning:
            warnings.append(ech_warning)

    fingerprint = normalized.get("fingerprint")
    if fingerprint is not None:
        raw_fingerprint = str(fingerprint).strip()
        lower_fingerprint = raw_fingerprint.lower()
        if lower_fingerprint == "none":
            normalized.pop("fingerprint", None)
            warnings.append("已移除 fingerprint=none")
        elif lower_fingerprint in BROWSER_CLIENT_FINGERPRINTS:
            if not normalized.get("client-fingerprint"):
                normalized["client-fingerprint"] = lower_fingerprint
            normalized.pop("fingerprint", None)
            warnings.append("已将 fingerprint 转换为 client-fingerprint，避免 mihomo 当作证书固定字段")
        elif not CERTIFICATE_PIN_PATTERN.fullmatch(raw_fingerprint):
            if normalized.get("type") == "trusttunnel":
                errors.append("TrustTunnel 证书指纹应为 SHA-256")
            normalized.pop("fingerprint", None)
            warnings.append("已移除不符合 SHA256 证书固定格式的 fingerprint")

    client_fingerprint = normalized.get("client-fingerprint")
    if client_fingerprint is not None:
        raw_client_fingerprint = str(client_fingerprint).strip()
        if not raw_client_fingerprint or raw_client_fingerprint.lower() == "none":
            normalized.pop("client-fingerprint", None)
            warnings.append("已移除空 client-fingerprint")
        elif raw_client_fingerprint != client_fingerprint:
            normalized["client-fingerprint"] = raw_client_fingerprint

    flow = str(normalized.get("flow") or "").strip().lower()
    if "xtls-rprx-vision" in flow and "smux" in normalized:
        smux_val = normalized.get("smux")
        smux_enabled = False
        if isinstance(smux_val, dict):
            smux_enabled = _normalize_bool_value(smux_val.get("enabled")) is True
        elif isinstance(smux_val, bool):
            smux_enabled = smux_val
        elif isinstance(smux_val, (str, int)):
            smux_enabled = _normalize_bool_value(smux_val) is True

        # 普通 smux 对 Vision 没有意义，还可能连不上 Xray 服务端。带 Brutal 的是明确配置：
        # mihomo 服务端支持 Vision + smux，Brutal 也只能靠 smux 协商，不能删。
        brutal_opts = smux_val.get("brutal-opts") if isinstance(smux_val, dict) else None
        brutal_enabled = isinstance(brutal_opts, dict) and _normalize_bool_value(brutal_opts.get("enabled")) is True
        if smux_enabled and not brutal_enabled:
            normalized.pop("smux", None)
            warnings.append("已自动移除与 xtls-rprx-vision 互斥的 smux 多路复用配置")

    errors.extend(validate_proxy_fields(normalized))
    return NormalizationResult(proxy=normalized, warnings=warnings, errors=errors)


def normalize_proxies(proxies: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    normalized_proxies: list[dict[str, Any]] = []
    warnings: list[str] = []
    errors: list[str] = []
    for proxy in proxies:
        result = normalize_proxy(proxy)
        name = result.proxy.get("name") or proxy.get("name") or "未命名节点"
        normalized_proxies.append(result.proxy)
        warnings.extend(f"节点 {name}: {warning}" for warning in result.warnings)
        errors.extend(f"节点 {name}: {error}" for error in result.errors)
    return normalized_proxies, warnings, errors


def normalize_proxies_for_mihomo(proxies: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized_proxies, _warnings, _errors = normalize_proxies(proxies)
    return normalized_proxies


def strip_internal_proxy_metadata(proxy: dict[str, Any]) -> dict[str, Any]:
    """移除仅供管理界面使用的来源、原名等内部字段。"""
    return {
        key: value
        for key, value in proxy.items()
        if not str(key).startswith(INTERNAL_PROXY_FIELD_PREFIX)
    }


def normalize_proxy_for_mihomo(proxy: dict[str, Any]) -> dict[str, Any]:
    return normalize_proxy(proxy).proxy


def _normalize_server_address(value: Any) -> tuple[str, str | None]:
    warning: str | None = None
    raw = value

    if isinstance(raw, (list, tuple)):
        if len(raw) == 1:
            raw = raw[0]
            warning = "已将单元素 server 列表规范化为字符串"
        else:
            return str(raw).strip(), None

    text = str(raw).strip()
    parsed_list = _parse_single_string_list(text)
    if parsed_list is not None:
        text = parsed_list
        warning = "已将列表字符串形式的 server 规范化为字符串"

    bracketed = _strip_ipv6_brackets(text)
    if bracketed != text:
        text = bracketed
        warning = "已移除 IPv6 server 外层方括号"

    return text, warning


def _parse_single_string_list(text: str) -> str | None:
    if not (text.startswith("[") and text.endswith("]")):
        return None
    try:
        parsed = ast.literal_eval(text)
    except Exception:
        return None
    if isinstance(parsed, list) and len(parsed) == 1:
        return str(parsed[0]).strip()
    return None


def _strip_ipv6_brackets(text: str) -> str:
    if not (text.startswith("[") and text.endswith("]")):
        return text
    inner = text[1:-1].strip()
    try:
        parsed = ipaddress.ip_address(inner)
    except ValueError:
        return text
    return inner if parsed.version == 6 else text


def _is_ipv6_literal(text: str) -> bool:
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return False
    return parsed.version == 6


def _normalize_hysteria2_hop_interval(value: Any) -> int | None:
    """把 Hysteria2 端口跳跃间隔收敛为 OpenClash/mihomo 可解析的整数秒。

    部分订阅源或旧版表单会写出 `5-25` 这种范围。当前 OpenClash 使用的
    mihomo 配置解析器会把 `hop-interval` 按整数读取，范围字符串会直接导致
    内核启动失败。因此这里取范围左侧的最小间隔，保留“较快切换端口”的原始意图，
    同时保证输出配置可以被真实内核加载。
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    if isinstance(value, float):
        return int(value) if value.is_integer() and value > 0 else None

    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        seconds = int(text)
        return seconds if seconds > 0 else None

    range_match = HOP_INTERVAL_RANGE_PATTERN.fullmatch(text)
    if range_match:
        start = int(range_match.group(1))
        end = int(range_match.group(2))
        if start > 0 and end > 0 and start <= end:
            return start
    return None


def _normalize_ech_opts(value: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(value, dict):
        return None, "已移除非字典 ech-opts"

    normalized = dict(value)
    warnings: list[str] = []

    if "enable" in normalized:
        enabled = _normalize_bool_value(normalized.get("enable"))
        if enabled is None:
            normalized.pop("enable", None)
            warnings.append("已移除无法解析为布尔值的 ech-opts.enable")
        else:
            normalized["enable"] = enabled

    for key in ("config", "query-server-name"):
        if key not in normalized:
            continue
        text = str(normalized[key]).strip()
        if text:
            normalized[key] = text
        else:
            normalized.pop(key, None)
            warnings.append(f"已移除空 ech-opts.{key}")

    if not normalized:
        return None, "已移除空 ech-opts"
    return normalized, "；".join(warnings) if warnings else None


def _normalize_bool_value(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in BOOL_TRUE_VALUES:
            return True
        if lowered in BOOL_FALSE_VALUES:
            return False
    return None


def validate_proxy_fields(proxy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    proxy_type = str(proxy.get("type", "")).strip().lower()
    if proxy_type == "masque":
        return ["不再支持 MASQUE 节点"]
    required_fields = PROTOCOL_REQUIRED_FIELDS.get(proxy_type, {"name", "type", "server", "port"})
    missing = [field for field in sorted(required_fields) if proxy.get(field) in (None, "")]
    if missing:
        errors.append(f"缺少必填字段: {', '.join(missing)}")

    if "port" in proxy:
        try:
            parse_strict_port(proxy.get("port"))
        except ValueError as exc:
            errors.append(str(exc))

    if proxy_type == "vless" and proxy.get("network") == "xhttp":
        options = proxy.get("xhttp-opts", {})
        if not isinstance(options, dict):
            errors.append("xhttp-opts 必须是对象")
        else:
            for label, section in (("xhttp-opts", options), ("download-settings", options.get("download-settings", {}))):
                if isinstance(section, dict) and "max-receive-buffer-per-stream" in section:
                    window = section["max-receive-buffer-per-stream"]
                    if type(window) is not int or not 0 <= window <= 2147483647:
                        errors.append(f"{label} 的单流接收窗口必须是 0 到 2147483647 之间的整数字节数")

    if proxy_type == "trusttunnel":
        if proxy.get("fingerprint") and _normalize_bool_value(proxy.get("skip-cert-verify")) is True:
            errors.append("TrustTunnel 指定证书指纹时不能跳过验证")
        if _normalize_bool_value(proxy.get("quic")) is True or proxy.get("alpn"):
            raw_alpn = proxy.get("alpn")
            if isinstance(raw_alpn, str):
                alpn_values = [item.strip().lower() for item in raw_alpn.split(",") if item.strip()]
            elif isinstance(raw_alpn, (list, tuple)):
                alpn_values = [str(item).strip().lower() for item in raw_alpn if str(item).strip()]
            else:
                alpn_values = []
            quic = _normalize_bool_value(proxy.get("quic")) is True
            if not quic and "h2" not in alpn_values:
                errors.append("TrustTunnel HTTP/2 模式需要 h2")
            if quic and "h3" not in alpn_values:
                errors.append("TrustTunnel 开启 QUIC 时 alpn 必须包含 h3")
        raw_max_streams = proxy.get("max-streams")
        try:
            max_streams = int(raw_max_streams) if raw_max_streams not in (None, "") and not isinstance(raw_max_streams, bool) else 0
        except (TypeError, ValueError):
            max_streams = 0
        if max_streams > 0 and (
            proxy.get("max-connections") not in (None, "")
            or proxy.get("min-streams") not in (None, "")
        ):
            errors.append("TrustTunnel 的 max-streams 与 max-connections / min-streams 互斥")
    return errors

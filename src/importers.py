import base64
import ipaddress
import json
import re
import os
import socket
import textwrap
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urljoin, urlparse

import requests
import yaml
from requests.adapters import HTTPAdapter
from urllib3 import connection as urllib3_connection
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

from trusttunnel import parse_trusttunnel
from normalizer import normalize_proxy, parse_strict_port


REQUIRED_PROXY_FIELDS = {"name", "type", "server", "port"}
SUPPORTED_SHARE_SCHEMES = ("ss://", "trojan://", "vmess://", "vless://", "hysteria2://", "hy2://", "tuic://", "anytls://", "tt://?")
DEFAULT_EXTERNAL_FETCH_DEADLINE_SECONDS = 30


def _external_fetch_deadline_seconds() -> float:
    """远程抓取总耗时上限；timeout 只是单次读超时，挡不住逐块慢速发送。"""
    try:
        value = float(os.getenv("EXTERNAL_FETCH_DEADLINE_SECONDS", ""))
    except ValueError:
        return float(DEFAULT_EXTERNAL_FETCH_DEADLINE_SECONDS)
    return value if value > 0 else float(DEFAULT_EXTERNAL_FETCH_DEADLINE_SECONDS)


MAX_REMOTE_SUBSCRIPTION_BYTES = 5 * 1024 * 1024
SAFE_RULESET_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
MAX_EXTERNAL_REDIRECTS = 5


class _FetchDeadlineGuard:
    """把远程抓取的总耗时上限落到 socket 层。

    requests 的 timeout 只限制单次 recv 的间隔，响应头阶段和 iter_content 凑满
    一个块之前都可能被慢速发送无限拖住。这里在发起请求前启动定时器，到期后对本次
    抓取创建的所有 socket 执行 shutdown(SHUT_RDWR)：阻塞中的 recv/handshake 会立即
    返回（仅 close 打断不了另一线程里阻塞的 recv）。

    登记时保存 socket.dup() 出的副本：shutdown 作用于底层连接本身，TLS 包装会
    detach 原 socket 对象，但副本 fd 仍指向同一连接；副本由本对象负责关闭，
    不会误伤被系统复用的 fd 编号。
    """

    def __init__(self, deadline: float):
        self.deadline = deadline
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self._expired = False
        self._closed = False
        self._timer: threading.Timer | None = None

    @property
    def expired(self) -> bool:
        return self._expired or time.monotonic() >= self.deadline

    def remaining(self) -> float:
        return self.deadline - time.monotonic()

    def start(self) -> None:
        self._timer = threading.Timer(max(0.0, self.remaining()), self._fire)
        self._timer.daemon = True
        self._timer.start()

    def register(self, sock: socket.socket) -> None:
        try:
            duplicate = sock.dup()
        except OSError:
            # 复制失败时无法从外部打断，直接关闭连接，宁可失败也不留无界阻塞。
            sock.close()
            raise
        with self._lock:
            if not (self._expired or self._closed):
                self._sockets.append(duplicate)
                return
        # 已到期或已结束：立即切断，不让新连接逃过上限。
        self._shutdown(duplicate)
        duplicate.close()

    def _fire(self) -> None:
        with self._lock:
            self._expired = True
            sockets = list(self._sockets)
        for sock in sockets:
            self._shutdown(sock)

    @staticmethod
    def _shutdown(sock: socket.socket) -> None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def close(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
        with self._lock:
            self._closed = True
            sockets, self._sockets = self._sockets, []
        for sock in sockets:
            try:
                sock.close()
            except OSError:
                pass


def _create_pinned_connection(conn, pinned_ip: str, deadline_guard: "_FetchDeadlineGuard | None"):
    timeout = conn.timeout
    if deadline_guard is not None:
        # 连接建立本身也不能超过总上限；剩余时间不足时直接判超时。
        remaining = deadline_guard.remaining()
        if remaining <= 0:
            raise socket.timeout("远程订阅下载超时")
        if not isinstance(timeout, (int, float)) or timeout > remaining:
            timeout = remaining
    sock = urllib3_connection.connection.create_connection(
        (pinned_ip, conn.port),
        timeout,
        source_address=conn.source_address,
        socket_options=conn.socket_options,
    )
    if deadline_guard is not None:
        deadline_guard.register(sock)
    return sock


class _PinnedHTTPConnection(HTTPConnection):
    """HTTP connection which never resolves the origin hostname again.

    The request URL and Host header still contain the original hostname; only
    the TCP destination is replaced with the IP address selected by the SSRF
    validator.  This closes the DNS-rebinding window between validation and
    connect().
    """

    def __init__(self, *args, pinned_ip: str, deadline_guard: "_FetchDeadlineGuard | None" = None, **kwargs):
        self._pinned_ip = pinned_ip
        self._deadline_guard = deadline_guard
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        return _create_pinned_connection(self, self._pinned_ip, self._deadline_guard)


class _PinnedHTTPSConnection(HTTPSConnection):
    """HTTPS equivalent retaining original hostname for SNI/cert checks."""

    def __init__(self, *args, pinned_ip: str, deadline_guard: "_FetchDeadlineGuard | None" = None, **kwargs):
        self._pinned_ip = pinned_ip
        self._deadline_guard = deadline_guard
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        return _create_pinned_connection(self, self._pinned_ip, self._deadline_guard)


class _PinnedHTTPConnectionPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSConnectionPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedIPHTTPAdapter(HTTPAdapter):
    """Requests adapter for a single, already-validated destination IP."""

    def __init__(self, hostname: str, pinned_ip: str, deadline_guard: "_FetchDeadlineGuard | None" = None, **kwargs):
        self.hostname = hostname
        self.pinned_ip = pinned_ip
        self.deadline_guard = deadline_guard
        super().__init__(**kwargs)

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        # External fetches are intentionally direct.  A proxy can otherwise
        # make the actual destination differ from the address we validated.
        if proxies and any(value for key, value in proxies.items() if key in {"http", "https", "all"}):
            raise ValueError("外部 URL 请求不允许使用代理")
        parsed = urlparse(request.url)
        scheme = parsed.scheme.lower()
        if parsed.hostname != self.hostname or scheme not in {"http", "https"}:
            raise ValueError("固定地址请求主机不匹配")
        pool_type = _PinnedHTTPSConnectionPool if scheme == "https" else _PinnedHTTPConnectionPool
        connection_kwargs = {"pinned_ip": self.pinned_ip, "deadline_guard": self.deadline_guard}
        if scheme == "https":
            # Keep SNI and certificate hostname verification bound to the URL
            # host while the socket connects to the pinned public IP.
            connection_kwargs.update(
                {
                    "assert_hostname": self.hostname,
                    "server_hostname": self.hostname,
                }
            )
        return pool_type(
            host=self.hostname,
            port=parsed.port or (443 if scheme == "https" else 80),
            maxsize=1,
            block=True,
            **connection_kwargs,
        )


def validate_ruleset_alias(name: str) -> str:
    alias = (name or "").strip()
    if alias in {".", ".."} or not SAFE_RULESET_NAME_PATTERN.fullmatch(alias):
        raise ValueError("规则集别名只能使用 1-64 位字母、数字、点、下划线或短横线")
    return alias


def safe_ruleset_file_path(alias: str, rule_format: str, ruleset_dir: str = "ruleset") -> Path:
    safe_alias = validate_ruleset_alias(alias)
    safe_format = validate_ruleset_alias(rule_format)
    base_dir = Path(ruleset_dir).resolve()
    target_path = (base_dir / f"{safe_alias}.{safe_format}").resolve()
    if base_dir != target_path.parent:
        raise ValueError("规则集文件路径越界")
    return target_path


def _normalize_node_list_snippet(raw_text: str) -> str | None:
    """把终端复制的节点片段整理成顶格列表；不是节点片段时返回 None。

    片段通常带统一缩进（`- name` 在第 3 列），复制时首行缩进又常被选区吃掉，变成首行
    顶格、后面几行还在原来的列。这两种写法 YAML 都解析不了，只能先把列对齐。
    """
    lines = [line.rstrip() for line in raw_text.splitlines()]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines or not lines[0].lstrip().startswith("- name:"):
        return None
    if len(lines) > 1 and lines[1].strip() and not lines[0].startswith(" "):
        # 第二行是同一节点的字段，比 "-" 多缩进 2 列，由此反推首行本来的缩进。
        list_indent = len(lines[1]) - len(lines[1].lstrip()) - 2
        if list_indent > 0:
            lines[0] = " " * list_indent + lines[0]
    return textwrap.dedent("\n".join(lines))


def parse_proxy_yaml(raw_text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """智能解析完整 OpenClash 配置、纯节点列表、onekey 片段、Base64 订阅或 URI 列表。"""
    if not raw_text or not raw_text.strip():
        raise ValueError("输入内容为空")

    _raise_if_html_response(raw_text)

    warnings: list[str] = []

    # onekey 格式检测：以 - name: 开头的节点列表（无 proxies: 包裹），含带缩进的片段
    snippet = _normalize_node_list_snippet(raw_text)
    if snippet is not None:
        try:
            # 尝试包装为 proxies 列表
            wrapped = f"proxies:\n{snippet}"
            loaded = yaml.safe_load(wrapped)
            if loaded and isinstance(loaded, dict) and "proxies" in loaded:
                proxies = loaded["proxies"]
                if isinstance(proxies, list) and proxies:
                    valid, validate_warnings = validate_proxies(proxies)
                    return valid, warnings + validate_warnings
        except Exception:
            pass  # 继续尝试其他解析方式

    attempts = _build_text_candidates(raw_text)
    errors: list[str] = []

    for label, candidate in attempts:
        try:
            _raise_if_html_response(candidate)
            # 同时有链接和 YAML（整页复制）时取 YAML：smux、ECH 这些字段链接里没有
            has_yaml_nodes = re.search(r"(?m)^\s*(?:proxies:\s*$|- name:|- \{)", candidate) is not None
            uri_proxies = [] if has_yaml_nodes else _parse_uri_lines(candidate)
            if uri_proxies:
                return validate_proxies(uri_proxies)

            normalized = _extract_yaml_candidate(candidate)
            try:
                loaded = yaml.safe_load(normalized)
                repaired_used = False
            except Exception:
                normalized = _repair_yaml_text(normalized)
                loaded = yaml.safe_load(normalized)
                repaired_used = True
            if loaded is None:
                raise ValueError("YAML 内容为空")

            if isinstance(loaded, dict):
                proxies = loaded.get("proxies")
                if not isinstance(proxies, list):
                    raise ValueError("完整配置中没有找到 proxies 列表")
            elif isinstance(loaded, list):
                proxies = loaded
            else:
                raise ValueError("YAML 必须是完整配置字典或节点列表")

            valid, validate_warnings = validate_proxies(proxies)
            if repaired_used:
                warnings.append(f"已自动修复缩进后解析: {label}")
            elif label != "原始内容":
                warnings.append(f"已自动修复/转换后解析: {label}")
            return valid, warnings + validate_warnings
        except Exception as exc:
            errors.append(f"{label}: {exc}")

    # YAML 部分坏了但内容里还有链接时退回链接，至少能导入节点
    for _label, candidate in attempts:
        uri_proxies = _parse_uri_lines(candidate)
        if uri_proxies:
            return validate_proxies(uri_proxies)

    detail = "\n".join(f"- {item}" for item in errors[-5:])
    raise ValueError(f"无法解析为有效节点。已尝试原文、自动修复、Base64 解码和 URI 列表。\n{detail}")


def normalize_subscription_content(content: str, content_type: str = "") -> str:
    """订阅链接返回内容预处理；HTML 基本代表反代到 Web UI 了。"""
    _raise_if_html_response(content, content_type)
    candidates = _build_text_candidates(content)
    return candidates[0][1] if candidates else content


def validate_proxies(proxies: list[Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """只做安全必要校验，不擅自删除 OpenClash 扩展字段。"""
    valid: list[dict[str, Any]] = []
    warnings: list[str] = []
    seen_names: set[str] = set()

    for index, proxy in enumerate(proxies, start=1):
        if not isinstance(proxy, dict):
            warnings.append(f"第 {index} 个节点不是 YAML 字典，已跳过")
            continue

        missing = REQUIRED_PROXY_FIELDS - set(proxy.keys())
        if missing:
            warnings.append(f"节点 {proxy.get('name', index)} 缺少字段: {', '.join(sorted(missing))}，已跳过")
            continue

        try:
            port = parse_strict_port(proxy["port"])
        except ValueError as exc:
            raise ValueError(f"节点 {proxy.get('name', index)}：{exc}") from exc

        normalized_result = normalize_proxy(proxy)
        normalized = normalized_result.proxy
        normalized["port"] = port
        warnings.extend(f"节点 {proxy['name']}: {warning}" for warning in normalized_result.warnings)
        warnings.extend(f"节点 {proxy['name']}: {error}，已跳过" for error in normalized_result.errors)
        if normalized_result.errors:
            continue
        name = str(normalized["name"])
        if name in seen_names:
            warnings.append(f"导入内容中存在重复节点名 {name}，后续重复项已跳过")
            continue
        seen_names.add(name)

        valid.append(normalized)

    if not valid:
        raise ValueError("没有解析出任何有效节点")
    return valid, warnings


def parse_share_link(share_link: str) -> dict[str, Any]:
    """解析常见单条分享链接，作为手动导入的补充能力。"""
    share_link = share_link.strip()
    if share_link.startswith("tt://?"):
        return parse_trusttunnel(share_link)
    parsed = urlparse(share_link)
    protocol = parsed.scheme.lower()
    if protocol == "ss":
        proxy = _parse_ss(parsed, share_link)
    elif protocol == "trojan":
        proxy = _parse_trojan(parsed)
    elif protocol == "vmess":
        return _parse_vmess(share_link)
    elif protocol in {"hysteria2", "hy2"}:
        proxy = _parse_hysteria2(parsed)
    elif protocol == "tuic":
        proxy = _parse_tuic(parsed)
    elif protocol == "vless":
        proxy = _parse_vless(parsed)
    elif protocol == "anytls":
        proxy = _parse_anytls(parsed)
    else:
        raise ValueError(f"暂不支持的分享链接协议: {protocol}")
    # 节点名在 #fragment（VMess 在 ps）。没有读取时同一台机器的两个 VLESS 会重名，后一个被跳过。
    name = " ".join(unquote(parsed.fragment).split())
    if name:
        proxy["name"] = name
    return proxy


def _extract_yaml_candidate(raw_text: str) -> str:
    lines = raw_text.strip().splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == "proxies:":
            return _dedent_block(lines[idx:]).strip()

    extracted_blocks: list[str] = []
    in_block = False
    base_indent = 0

    for line in lines:
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        starts_node = stripped.startswith("- name:") or stripped.startswith("- {")

        if starts_node:
            in_block = True
            base_indent = indent
            extracted_blocks.append(line[base_indent:])
            continue

        if not in_block:
            continue

        if not stripped:
            extracted_blocks.append("")
            continue

        # 缩进更深但不像 YAML 的行（终端的标题、二维码）表示节点已结束
        if indent > base_indent and (":" in stripped or stripped.startswith("-")):
            extracted_blocks.append(line[base_indent:])
            continue

        in_block = False

    if extracted_blocks:
        return "\n".join(extracted_blocks).strip()
    return raw_text


def _build_text_candidates(raw_text: str) -> list[tuple[str, str]]:
    text = raw_text.strip().replace("\r\n", "\n").replace("\r", "\n")
    candidates: list[tuple[str, str]] = [("原始内容", text)]

    repaired = _repair_yaml_text(text)
    if repaired != text:
        candidates.append(("自动修复缩进", repaired))

    for decoded in _maybe_decode_base64(text):
        candidates.append(("Base64 解码内容", decoded))
        decoded_repaired = _repair_yaml_text(decoded)
        if decoded_repaired != decoded:
            candidates.append(("Base64 解码后自动修复缩进", decoded_repaired))

    extracted = _extract_yaml_candidate(text)
    if extracted != text:
        candidates.append(("提取 YAML 节点片段", extracted))
        extracted_repaired = _repair_yaml_text(extracted)
        if extracted_repaired != extracted:
            candidates.append(("提取节点片段后自动修复缩进", extracted_repaired))

    seen: set[str] = set()
    unique: list[tuple[str, str]] = []
    for label, value in candidates:
        if value and value not in seen:
            unique.append((label, value))
            seen.add(value)
    return unique


def _repair_yaml_text(raw_text: str) -> str:
    lines = [line.rstrip() for line in raw_text.strip().splitlines()]
    lines = [line for line in lines if not _is_noise_line(line)]
    if not lines:
        return raw_text.strip()

    # 检测并修复 4 空格缩进问题（onekey 常见输出格式）
    # 判断条件：存在以4空格开头但不是8空格的行，且没有以2空格开头的行
    has_4space = any(line.startswith("    ") and not line.startswith("      ") for line in lines if line.strip())
    has_2space = any(line.startswith("  ") and not line.startswith("    ") for line in lines if line.strip())
    if has_4space and not has_2space:
        fixed_lines = []
        for line in lines:
            if not line.strip():
                fixed_lines.append("")
                continue
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if indent > 0:
                # 将 4 空格缩进转为 2 空格
                new_indent = (indent // 4) * 2 + (indent % 4 // 2)
                fixed_lines.append("  " * new_indent + stripped)
            else:
                fixed_lines.append(line)
        lines = fixed_lines

    if any(line.strip().startswith("- ") for line in lines):
        lines = _dedent_block(lines).splitlines()
        repaired: list[str] = []
        current_base = 0
        for line in lines:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if stripped.startswith("- "):
                current_base = indent
                repaired.append(line[current_base:])
            elif stripped and repaired and not line.startswith(" ") and ":" in stripped:
                repaired.append("  " + stripped)
            else:
                repaired.append(line[current_base:] if current_base and len(line) >= current_base else line)
        return "\n".join(repaired)

    return _dedent_block(lines).strip()


def _dedent_block(lines: list[str]) -> str:
    non_empty = [line for line in lines if line.strip()]
    if not non_empty:
        return "\n".join(lines)
    min_indent = min(len(line) - len(line.lstrip()) for line in non_empty)
    return "\n".join(line[min_indent:] if len(line) >= min_indent else line for line in lines)


def _is_noise_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    # 原有过滤：OpenClash 输出标记
    if stripped.startswith(("OpenClash YAML 配置", "分享链接", "配置如下", "节点信息", "```")):
        return True
    # 原有过滤：终端符号
    if stripped.startswith(("➜", "✔", "✖", "⚡", "│", "─", "═")):
        return True
    # 新增 onekey 过滤：脚本进度标记和状态输出
    if stripped.startswith(("[*]", "[+]", "[-]", "[OK]", "[ERROR]", "[INFO]")):
        return True
    # 过滤 ANSI 颜色代码开头的行
    if stripped.startswith("\x1b["):
        return True
    return False


def _maybe_decode_base64(text: str) -> list[str]:
    compact = "".join(text.strip().split())
    if len(compact) < 16 or re.search(r"[^A-Za-z0-9+/=_-]", compact):
        return []
    results: list[str] = []
    for candidate in {compact, compact.replace("-", "+").replace("_", "/")}:
        try:
            decoded = base64.b64decode(candidate + "=" * (-len(candidate) % 4), validate=False).decode("utf-8")
            if any(marker in decoded for marker in ("proxies:", *SUPPORTED_SHARE_SCHEMES)):
                results.append(decoded)
        except Exception:
            continue
    return results


def _parse_uri_lines(text: str) -> list[dict[str, Any]]:
    proxies: list[dict[str, Any]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(SUPPORTED_SHARE_SCHEMES):
            proxies.append(parse_share_link(stripped))
    return proxies


def _raise_if_html_response(text: str, content_type: str = "") -> None:
    head = text.lstrip()[:500].lower()
    if "text/html" in content_type.lower() or head.startswith("<!doctype html") or head.startswith("<html") or "streamlit" in head:
        raise ValueError("订阅地址返回的是 HTML 页面，不是 YAML 订阅。通常是反代把 /sub/ 转发到了 Web UI，请将 /sub/ 和 /health 转发到 FastAPI API 端口 8000。")


def _query(parsed) -> dict[str, str]:
    return {key: values[-1] for key, values in parse_qs(parsed.query).items() if values}


def _parse_ss(parsed, original: str) -> dict[str, Any]:
    # SIP002 的末尾斜杠、插件参数和备注都不属于端口。旧版则整体编码到 Base64。
    raw = original[len("ss://") :].partition("#")[0].partition("?")[0]
    if "@" in raw:
        userinfo, hostport = raw.rsplit("@", 1)
        method_password = unquote(userinfo)
        if ":" not in method_password:
            method_password = base64.b64decode(_pad_base64(method_password), altchars=b"-_", validate=True).decode()
    else:
        decoded = base64.b64decode(_pad_base64(unquote(raw)), altchars=b"-_", validate=True).decode()
        method_password, hostport = decoded.rsplit("@", 1)
    method, password = method_password.split(":", 1)
    server, port = _split_host_port(hostport.removesuffix("/"), None)
    proxy = {
        "name": f"ss-{server}",
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": method,
        "password": password,
        "udp": True,
    }
    params = _query(parsed)
    if _query_bool(params, ("udp-over-tcp", "uot")):
        proxy["udp-over-tcp"] = True
    if params.get("plugin"):
        proxy["plugin"], proxy["plugin-opts"] = _ss_plugin(params["plugin"])
    return proxy


def _ss_plugin(value: str) -> tuple[str, dict[str, Any]]:
    """只转换内核支持的插件选项，无法表示的参数交给用户用 YAML 指定。"""
    name, *items = value.split(";")
    options = {}
    for item in items:
        key, sep, val = item.partition("=")
        if key:
            options[key] = val if sep else "true"
    if name in {"obfs-local", "simple-obfs", "obfs"} and options.keys() <= {"obfs", "obfs-host"}:
        if options.get("obfs") in {"tls", "http"}:
            result = {"mode": options["obfs"]}
            if options.get("obfs-host"):
                result["host"] = options["obfs-host"]
            return "obfs", result
    if name == "v2ray-plugin" and options.keys() <= {"mode", "host", "path", "tls", "mux"}:
        if options.get("mode", "websocket") == "websocket":
            result = {"mode": "websocket"}
            for key in ("host", "path"):
                if options.get(key):
                    result[key] = options[key]
            for key in ("tls", "mux"):
                if key in options:
                    flag = _query_bool(options, (key,))
                    if flag is None:
                        raise ValueError("SS 插件开关参数无效，请检查链接或改用 YAML")
                    result[key] = flag
            return "v2ray-plugin", result
    raise ValueError("该 SS 插件或插件参数暂不支持，请改用 YAML 导入")


def _alpn_values(value: str | list[str]) -> list[str]:
    items = value.split(",") if isinstance(value, str) else value
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise ValueError("ALPN 必须是逗号分隔的字符串或字符串列表")
    return [item.strip() for item in items if item.strip()]


def _set_share_transport(proxy: dict, params: dict, network: str) -> None:
    """把链接里的传输参数写入对应容器，Host 与证书用的服务器名称分别保存。"""
    network = network.lower()
    path = params.get("path") or "/"
    host = params.get("host")
    proxy["network"] = network
    if network in {"ws", "httpupgrade"}:
        opts = {"path": path}
        if host:
            opts["headers"] = {"Host": host}
        if network == "httpupgrade":
            proxy["network"] = "ws"
            opts["v2ray-http-upgrade"] = True
        proxy["ws-opts"] = opts
    elif network == "h2":
        proxy["h2-opts"] = {"path": path}
        if host:
            proxy["h2-opts"]["host"] = [host]
    elif network == "http":
        proxy["http-opts"] = {"path": [path]}
        if host:
            proxy["http-opts"]["headers"] = {"Host": [host]}
    elif network == "grpc":
        service = params.get("serviceName") or params.get("path")
        if service:
            proxy["grpc-opts"] = {"grpc-service-name": service}
    elif network == "xhttp":
        opts = {"path": path}
        for key in ("host", "mode"):
            if params.get(key):
                opts[key] = params[key]
        proxy["xhttp-opts"] = opts


def _parse_trojan(parsed) -> dict[str, Any]:
    password, host = parsed.netloc.split("@", 1)
    server, port = _split_host_port(host, 443)
    params = _query(parsed)
    proxy = {
        "name": f"trojan-{server}",
        "type": "trojan",
        "server": server,
        "port": port,
        "password": unquote(password),
        "udp": True,
    }
    if "sni" in params:
        proxy["sni"] = params["sni"]
    if params.get("type"):
        _set_share_transport(proxy, params, params["type"])
    if params.get("alpn"):
        proxy["alpn"] = _alpn_values(params["alpn"])
    if params.get("fp"):
        proxy["client-fingerprint"] = params["fp"]
    return proxy


def _parse_vmess(share_link: str) -> dict[str, Any]:
    payload = share_link[len("vmess://") :].strip()
    info = json.loads(base64.urlsafe_b64decode(_pad_base64(payload)).decode("utf-8"))
    if not isinstance(info, dict):
        raise ValueError("VMess 链接缺少节点对象")
    proxy = {
        "name": info.get("ps") or f"vmess-{info.get('add', 'server')}",
        "type": "vmess",
        "server": info.get("add"),
        "port": parse_strict_port(info.get("port", 443)),
        "uuid": info.get("id"),
        "alterId": int(info.get("aid") or 0),
        "cipher": info.get("scy") or info.get("security") or "auto",
        "tls": str(info.get("tls") or "").lower() in {"tls", "true", "1"},
        "udp": True,
    }
    if info.get("sni"):
        proxy["servername"] = info["sni"]
    if info.get("alpn"):
        proxy["alpn"] = _alpn_values(info["alpn"])
    if info.get("fp"):
        proxy["client-fingerprint"] = info["fp"]
    network = str(info.get("net") or "tcp").lower()
    # 旧版 v2rayN 用 net=http 表示 H2，type=http 才表示 TCP 的 HTTP 请求头。
    if info.get("type") == "http":
        network = "http"
    elif network == "http":
        network = "h2"
    _set_share_transport(proxy, info, network)
    return proxy


def _parse_hysteria2(parsed) -> dict[str, Any]:
    password, host = parsed.netloc.split("@", 1)
    server, port = _split_host_port(host, 443)
    params = _query(parsed)
    proxy = {
        "name": f"hy2-{server}",
        "type": "hysteria2",
        "server": server,
        "port": port,
        "password": unquote(password),
        "sni": params.get("sni", server),
        "skip-cert-verify": params.get("insecure", "0") in {"1", "true"},
        "alpn": ["h3"],
        "udp": True,
    }
    if "mport" in params:
        proxy["ports"] = params["mport"]
        proxy["hop-interval"] = 30
    return proxy


def _parse_tuic(parsed) -> dict[str, Any]:
    userinfo, host = parsed.netloc.split("@", 1)
    uuid, password = userinfo.split(":", 1)
    server, port = _split_host_port(host, 443)
    params = _query(parsed)
    return {
        "name": f"tuic-{server}",
        "type": "tuic",
        "server": server,
        "port": port,
        "uuid": uuid,
        "password": unquote(password),
        "sni": params.get("sni", server),
        "alpn": _alpn_values(params.get("alpn", "h3")),
        "skip-cert-verify": params.get("allow_insecure", "0") in {"1", "true"},
        "reduce-rtt": True,
        "udp-relay-mode": params.get("udp_relay_mode", "native"),
        "congestion-controller": params.get("congestion_control", "bbr"),
        "udp": True,
    }


def _parse_vless(parsed) -> dict[str, Any]:
    uuid, host = parsed.netloc.split("@", 1)
    server, port = _split_host_port(host, 443)
    params = _query(parsed)
    proxy = {
        "name": f"vless-{server}",
        "type": "vless",
        "server": server,
        "port": port,
        "uuid": uuid,
        "tls": params.get("security") in {"reality", "tls"},
        "udp": True,
    }
    if "flow" in params:
        proxy["flow"] = params["flow"]
    # encryption=none 是 VLESS 分享链接的默认写法，不算启用加密。
    encryption = params.get("encryption", "")
    if encryption and encryption != "none":
        proxy["encryption"] = encryption
    if params.get("alpn"):
        proxy["alpn"] = _alpn_values(params["alpn"])
    network = (params.get("type") or "tcp").lower()
    if network == "tcp" and params.get("headerType") == "http":
        network = "http"
    elif network == "http":
        network = "h2"
    _set_share_transport(proxy, params, network)
    if "sni" in params:
        proxy["servername"] = params["sni"]
    if "fp" in params:
        proxy["client-fingerprint"] = params["fp"]
    if "pbk" in params:
        proxy["reality-opts"] = {"public-key": params["pbk"]}
        if "sid" in params:
            proxy["reality-opts"]["short-id"] = params["sid"]
    return proxy


def _parse_anytls(parsed) -> dict[str, Any]:
    password, host = parsed.netloc.split("@", 1)
    server, port = _split_host_port(host, 443)
    params = _query(parsed)
    alpn = params.get("alpn", "h2,http/1.1")
    proxy = {
        "name": f"anytls-{server}",
        "type": "anytls",
        "server": server,
        "port": port,
        "password": unquote(password),
        "sni": params.get("sni", server),
        "alpn": _alpn_values(alpn),
        "client-fingerprint": "chrome",
        "skip-cert-verify": params.get("insecure", "0") in {"1", "true"},
        "udp": True,
    }
    ech_opts = _parse_ech_opts(params)
    if ech_opts:
        proxy["ech-opts"] = ech_opts
    return proxy


def _parse_ech_opts(params: dict[str, str]) -> dict[str, Any]:
    ech_enabled = _query_bool(params, ("ech", "ech-enable"))
    ech_config = _first_query_value(params, ("ech_config", "ech-config", "echConfig"))
    ech_query_server_name = _first_query_value(
        params,
        ("ech-query-server-name", "ech_query_server_name"),
    )

    if ech_enabled is None and not ech_config and not ech_query_server_name:
        return {}

    ech_opts: dict[str, Any] = {"enable": True if ech_enabled is None else ech_enabled}
    if ech_config:
        ech_opts["config"] = ech_config.strip()
    if ech_query_server_name:
        ech_opts["query-server-name"] = ech_query_server_name.strip()
    return ech_opts


def _query_bool(params: dict[str, str], keys: tuple[str, ...]) -> bool | None:
    value = _first_query_value(params, keys)
    if value is None:
        return None
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    return None


def _first_query_value(params: dict[str, str], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = params.get(key)
        if value is not None and value.strip():
            return value
    return None


def _split_host_port(hostport: str, default_port: int | None) -> tuple[str, int]:
    """IPv6 的方括号属于 URI 语法，不能作为 server 或默认 SNI 的一部分。"""
    if hostport.startswith("["):
        host, closing, suffix = hostport[1:].partition("]")
        if not closing or (suffix and not suffix.startswith(":")):
            raise ValueError("IPv6 地址格式无效")
        ipaddress.IPv6Address(host)
        port = suffix[1:] if suffix else default_port
    elif ":" in hostport:
        host, port = hostport.rsplit(":", 1)
    else:
        host, port = hostport, default_port
    if not host or "/" in host:
        raise ValueError("节点地址为空或格式无效")
    return host, parse_strict_port(port)


def _pad_base64(value: str) -> bytes:
    cleaned = value.encode("utf-8")
    return cleaned + b"=" * (-len(cleaned) % 4)


def _resolve_public_external_url(url: str) -> tuple[str, tuple[str, ...]]:
    """Validate an external URL and return the exact public IPs to try.

    The returned addresses are part of the request contract: callers must use
    the pinned transport below instead of resolving the hostname a second time.
    """
    parsed = urlparse((url or "").strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("只支持 http/https URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL 不允许包含用户认证信息")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("URL 端口无效") from exc

    host = parsed.hostname
    try:
        addresses = {
            info[4][0]
            for info in socket.getaddrinfo(
                host,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        }
    except OSError as exc:
        raise ValueError(f"无法解析 URL 主机: {host}") from exc

    public_addresses: list[str] = []
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if (
            not ip.is_global
            or
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError("URL 解析到内网、本机或保留地址，已拒绝服务端访问")
        public_addresses.append(str(ip))
    if not public_addresses:
        raise ValueError("URL 没有可连接的公开地址")
    return parsed.geturl(), tuple(sorted(set(public_addresses)))


def validate_external_url(url: str) -> str:
    """限制服务端主动访问目标，避免公开注册场景下被用来探测内网。"""
    safe_url, _addresses = _resolve_public_external_url(url)
    return safe_url


def _external_host_header(parsed) -> str:
    host = str(parsed.hostname or "")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    if port and port != default_port:
        host = f"{host}:{port}"
    return host


def fetch_text_from_external_url(url: str, timeout: int = 15) -> tuple[str, str]:
    current_url = (url or "").strip()
    # 总耗时上限在 socket 层强制生效（见 _FetchDeadlineGuard），覆盖连接、响应头与正文。
    deadline_guard = _FetchDeadlineGuard(time.monotonic() + _external_fetch_deadline_seconds())
    deadline_guard.start()
    session = requests.Session()
    # Do not inherit HTTP(S)_PROXY/ALL_PROXY from the host.  The adapter also
    # rejects explicit proxies so the validated IP is the actual destination.
    session.trust_env = False
    session.proxies = {}
    try:
        try:
            return _fetch_with_deadline(session, current_url, timeout, deadline_guard)
        except ValueError:
            if deadline_guard.expired:
                raise ValueError("远程订阅下载超时") from None
            raise
        except Exception:
            # 定时器切断连接后，底层可能表现为连接重置、IncompleteRead 等任意异常。
            if deadline_guard.expired:
                raise ValueError("远程订阅下载超时") from None
            raise
    finally:
        deadline_guard.close()
        session.close()


def _fetch_with_deadline(
    session: requests.Session,
    current_url: str,
    timeout: int,
    deadline_guard: _FetchDeadlineGuard,
) -> tuple[str, str]:
    for redirect_index in range(MAX_EXTERNAL_REDIRECTS + 1):
        if deadline_guard.expired:
            raise ValueError("远程订阅下载超时")
        safe_url, addresses = _resolve_public_external_url(current_url)
        parsed = urlparse(safe_url)
        response = None
        last_error: Exception | None = None
        for address in addresses:
            if deadline_guard.expired:
                raise ValueError("远程订阅下载超时")
            adapter = _PinnedIPHTTPAdapter(parsed.hostname or "", address, deadline_guard=deadline_guard)
            session.mount(f"{parsed.scheme.lower()}://", adapter)
            try:
                response = session.get(
                    safe_url,
                    headers={"Host": _external_host_header(parsed)},
                    timeout=timeout,
                    stream=True,
                    allow_redirects=False,
                )
                break
            except requests.RequestException as exc:
                last_error = exc
                response = None
        if response is None:
            if deadline_guard.expired:
                raise ValueError("远程订阅下载超时") from last_error
            raise ValueError("远程 URL 连接失败") from last_error

        if 300 <= response.status_code < 400:
            try:
                location = response.headers.get("location")
            finally:
                response.close()
            if not location:
                raise ValueError("远程 URL 重定向缺少目标地址")
            if redirect_index >= MAX_EXTERNAL_REDIRECTS:
                raise ValueError("远程 URL 重定向次数过多")
            # The next loop validates and pins the redirect destination;
            # no redirect is followed implicitly by requests.
            current_url = urljoin(safe_url, location)
            continue

        try:
            response.raise_for_status()
            content_type = response.headers.get("content-type", "")
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_content(chunk_size=65536):
                if deadline_guard.expired:
                    raise ValueError("远程订阅下载超时")
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_REMOTE_SUBSCRIPTION_BYTES:
                    raise ValueError("远程订阅内容超过 5MB，已停止下载")
                chunks.append(chunk)
            # 被定时器切断的连接在“读到 EOF 才结束”的响应里看起来像正常结束，必须再判一次。
            if deadline_guard.expired:
                raise ValueError("远程订阅下载超时")
            return b"".join(chunks).decode(response.encoding or "utf-8", errors="replace"), content_type
        finally:
            response.close()
    raise ValueError("远程 URL 重定向次数过多")


def tag_import_source(source_name: str, source_type: str, proxies: list[dict]) -> tuple[list[dict], dict]:
    """给导入节点打来源标签，并返回对应的 import_sources 条目。"""
    source_id = uuid.uuid4().hex
    imported_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    clean_name = (source_name or "").strip() or source_type
    tagged_proxies = []
    for proxy in proxies:
        tagged = dict(proxy)
        tagged["_source_id"] = source_id
        tagged["_source_name"] = clean_name
        tagged["_origin_name"] = str(proxy.get("name", ""))
        tagged_proxies.append(tagged)
    source_dict = {
        "id": source_id,
        "name": clean_name,
        "type": source_type,
        "node_count": len(tagged_proxies),
        "imported_at": imported_at,
    }
    return tagged_proxies, source_dict

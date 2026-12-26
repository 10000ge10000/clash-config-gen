import logging
import os
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path

import requests

from auth import get_bool_env
from config_builder import (
    BUILTIN_RULESET_DIR,
    DUSTINWIN_PROVIDERS_MAP,
    DUSTINWIN_RULESET_BASE_URL,
    DUSTINWIN_RULESET_INTERVAL,
    META_RULESET_BASE_URL,
    get_ruleset_update_interval,
)

LOGGER = logging.getLogger(__name__)
DEFAULT_RULESET_CACHE_DIR = Path("/app/ruleset/dustinwin")
RULESET_CACHE_DIR = Path(os.getenv("RULESET_CACHE_DIR") or DEFAULT_RULESET_CACHE_DIR)
_META_CONTENTS_URL = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/contents/geo/geosite"
_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_RETRY_DELAYS = (60, 300, 1800, 3600)
_STARTED = False
_START_LOCK = threading.Lock()


def ruleset_cache_enabled() -> bool:
    raw = os.getenv("RULESET_CACHE_ENABLED", "true").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _bundled_ruleset_files() -> set[str]:
    return {str(config["file"]) for config in DUSTINWIN_PROVIDERS_MAP.values() if config.get("bundled")}


def get_ruleset_cache_path(file_name: str) -> Path:
    safe_name = Path(file_name).name
    # 本项目维护的规则集直接读随代码发布的文件，不走下载缓存。
    if safe_name in _bundled_ruleset_files():
        return BUILTIN_RULESET_DIR / safe_name
    return RULESET_CACHE_DIR / safe_name


def _download_ruleset(url: str, timeout: int) -> bytes:
    """仅为项目内置的 MetaCubeX 文件提供同仓库、同分支的 GitHub 官方备用地址。"""
    try:
        response = requests.get(url, timeout=timeout)
        response.raise_for_status()
    except requests.RequestException:
        if not url.startswith(META_RULESET_BASE_URL + "/"):
            raise
        file_name = url.rsplit("/", 1)[-1]
        response = requests.get(
            f"{_META_CONTENTS_URL}/{file_name}?ref=meta",
            headers={"Accept": "application/vnd.github.raw+json"},
            timeout=timeout,
        )
        response.raise_for_status()
    return response.content


def _check_ruleset_content(content: bytes, provider: dict) -> None:
    if not content:
        raise ValueError("下载内容为空")
    if provider["format"] == "mrs":
        if not content.startswith(_ZSTD_MAGIC) or len(content) <= len(_ZSTD_MAGIC):
            raise ValueError("下载内容不是 MRS 压缩文件")
        return
    text = content.decode("utf-8-sig").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith(("#", "//"))]
    if not lines or text.startswith("<") or (provider["behavior"] == "classical" and any("," not in line for line in lines)):
        raise ValueError("下载内容不是有效规则列表")


def _check_mrs_file(path: Path, behavior: str) -> None:
    # 内核可用时完整解析，拦住只有压缩文件头、传输中途截断或规则类型不符的响应。
    if not get_bool_env("MIHOMO_VALIDATE_ENABLED", True):
        return
    binary = shutil.which(os.getenv("MIHOMO_BINARY", "mihomo"))
    if not binary:
        return
    result = subprocess.run(
        [binary, "convert-ruleset", behavior, "mrs", str(path), os.devnull],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False,
    )
    if result.returncode:
        raise ValueError("mihomo 无法解析下载的 MRS 规则集")


def update_dustinwin_rulesets(timeout: int = 30, *, only_files: set[str] | None = None) -> dict:
    """下载内置规则集到本地缓存；失败不覆盖已有可用文件。"""
    RULESET_CACHE_DIR.mkdir(parents=True, exist_ok=True)
    updated = 0
    failed_files = []
    sources = {
        str(config["file"]): config
        for config in DUSTINWIN_PROVIDERS_MAP.values()
        if not config.get("bundled") and (only_files is None or config["file"] in only_files)
    }

    for file_name, provider in sorted(sources.items()):
        url = provider.get("url") or f"{DUSTINWIN_RULESET_BASE_URL}/{file_name}"
        target_path = get_ruleset_cache_path(file_name)
        temp_path: Path | None = None
        try:
            content = _download_ruleset(url, timeout)
            _check_ruleset_content(content, provider)
            # 同目录唯一临时文件 + os.replace，避免多进程/多线程并发写同一个 .tmp。
            fd, temp_name = tempfile.mkstemp(
                dir=str(RULESET_CACHE_DIR), prefix=f".{target_path.name}.", suffix=".tmp"
            )
            temp_path = Path(temp_name)
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
            if provider["format"] == "mrs":
                _check_mrs_file(temp_path, provider["behavior"])
            os.replace(temp_path, target_path)
            updated += 1
        except Exception as exc:
            failed_files.append(file_name)
            try:
                if temp_path is not None:
                    temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            LOGGER.warning("更新规则集失败: %s (%s)", file_name, type(exc).__name__)
    return {"updated": updated, "failed": len(failed_files), "failed_files": failed_files}


def _background_loop() -> None:
    interval = max(get_ruleset_update_interval(), 3600)
    next_full = 0.0
    pending = None
    retries = 0
    while True:
        now = time.monotonic()
        if now >= next_full:
            next_full = now + interval
            pending = None
            retries = 0
        try:
            stats = update_dustinwin_rulesets(only_files=pending) if pending else update_dustinwin_rulesets()
            pending = set(stats.get("failed_files", []))
            LOGGER.info("规则集更新完成: updated=%s failed=%s", stats["updated"], stats["failed"])
            retry = bool(pending)
        except Exception:
            LOGGER.exception("规则集更新异常，将稍后重试")
            retry = True
        # 失败项单独退避重试，不能让一次上游 503 造成整周缺档，也不推迟正常的全量更新。
        delay = max(0.0, next_full - time.monotonic())
        if retry:
            delay = min(delay, _RETRY_DELAYS[min(retries, len(_RETRY_DELAYS) - 1)])
            retries += 1
        time.sleep(delay)


def start_ruleset_update_worker() -> None:
    global _STARTED
    if not ruleset_cache_enabled():
        return
    with _START_LOCK:
        if _STARTED:
            return
        _STARTED = True
    try:
        initial_delay = int(os.getenv("RULESET_INITIAL_UPDATE_DELAY", "5") or "5")
    except ValueError:
        initial_delay = 5

    def delayed_start() -> None:
        time.sleep(max(initial_delay, 0))
        _background_loop()

    thread = threading.Thread(target=delayed_start, name="ruleset-updater", daemon=True)
    thread.start()


def expected_ruleset_interval() -> int:
    return max(get_ruleset_update_interval(), DUSTINWIN_RULESET_INTERVAL)

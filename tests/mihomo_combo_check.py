"""用本机 HTTP 代理记录 Mihomo 组合测速请求。运行 PYTHONPATH=src python tests/mihomo_combo_check.py。"""
import json
import socket
import subprocess
import tempfile
import threading
import time
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener

import yaml

from config_builder import generate_minimal_proxy_groups


class Probe(BaseHTTPRequestHandler):
    def do_CONNECT(self):
        self.send_response(200)
        self.end_headers()
        self.close_connection = False

    def do_GET(self):
        self.server.hits += 1
        time.sleep(self.server.delay / 1000)
        self.send_response(204)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def check(servers):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        controller = "127.0.0.1:" + str(sock.getsockname()[1])
    url = "http://127.0.0.1:18080/health"
    leaves = [{"name": "ALI" + str(i), "members": [f"ALI{i}-A", f"ALI{i}-B"]} for i in range(1, 4)]
    names = [n for leaf in leaves for n in leaf["members"]]
    combo = {"name": "ALI", "members": [], "subgroups": [g["name"] for g in leaves]}
    proxies = [{"name": n, "type": "http", "server": "127.0.0.1", "port": s.server_port}
               for n, s in zip(names, servers)]
    groups = generate_minimal_proxy_groups(proxies, url, 3600, 30, "udp", [combo, *leaves])
    ali = next(group for group in groups if group["name"] == "ALI")
    assert ali["type"] == "url-test" and ali["tolerance"] == 50 and ali["proxies"] == names and not ali["hidden"]
    # 隔离其他策略组的定时探测，确保计数只来自 ALI。
    config = {"external-controller": controller, "proxies": proxies, "proxy-groups": [ali],
              "rules": ["MATCH,ALI"], "log-level": "warning"}
    client = build_opener(ProxyHandler({}))
    query = "/delay?" + urlencode({"url": url, "timeout": 2000})

    def request(path):
        with client.open("http://" + controller + path, timeout=5) as response:
            return json.load(response)

    def measure(endpoint, failed=None):
        before = [s.hits for s in servers]
        result = request(endpoint + query)
        tested = [name for name, s, count in zip(names, servers, before) if s.hits > count]
        print(endpoint, tested, result, flush=True)
        if endpoint == "/group/ALI":
            assert tested == names and {key for key, delay in result.items() if delay} == set(names) - {failed}
        else:
            assert len(tested) == 1 and result["delay"] > 0
        return tested

    for server, delay in zip(servers, [200, 160, 125, 100, 15, 180]):
        server.delay = delay
    with tempfile.TemporaryDirectory() as home:
        path = Path(home) / "config.yaml"
        path.write_text(yaml.safe_dump(config))
        with subprocess.Popen(["mihomo", "-d", home, "-f", str(path)]) as proc:
            try:
                for _ in range(100):
                    if proc.poll() is not None:
                        raise RuntimeError("Mihomo 启动失败")
                    try:
                        request("/version")
                        break
                    except OSError:
                        time.sleep(.05)
                time.sleep(1)
                measure("/group/ALI")
                time.sleep(1.2)
                tested = measure("/proxies/ALI")
                assert tested == [names[4]]
                # 延迟差在容差内时保持原出口。
                servers[4].delay, servers[1].delay = 35, 15
                measure("/group/ALI")
                time.sleep(1.2)
                assert measure("/proxies/ALI") == [names[4]]
                servers[4].delay = 220
                measure("/group/ALI")
                time.sleep(1.2)
                assert measure("/proxies/ALI") == [names[1]]
                # 原出口超时，即使备用仅比上次测速快不到 50 ms，也应切换。
                servers[1].delay, servers[4].delay = 3000, 30
                measure("/group/ALI", failed=names[1])
                time.sleep(1.2)
                assert measure("/proxies/ALI") == [names[4]]
            finally:
                proc.terminate()


if __name__ == "__main__":
    with ExitStack() as stack:
        nodes = []
        for _ in range(6):
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Probe))
            server.hits = 0
            threading.Thread(target=server.serve_forever, daemon=True, kwargs={"poll_interval": .05}).start()
            stack.callback(server.shutdown)
            nodes.append(server)
        check(nodes)

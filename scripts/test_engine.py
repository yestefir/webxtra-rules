"""Replay the example requests against a built engine: test_engine.py <waf binary>."""
import http.client
import http.server
import json
import re
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

import yaml
from rule_sources import materialize

root = pathlib.Path(__file__).resolve().parent.parent


def load(path):
    return yaml.safe_load((root / path).read_text(encoding="utf-8"))


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.rfile.read(int(self.headers.get("content-length") or 0))
        # /_next/static/chunks/v-<version>.js stands for the client script that
        # announces the Next.js version.
        match = re.fullmatch(r"/_next/static/chunks/v-([0-9.]+)\.js", self.path)
        body = b"ok"
        self.send_response(200)
        if match:
            body = b'var a=1;window.next={version:"' + match.group(1).encode() + b'",appDir:!0},b()'
            self.send_header("content-type", "application/javascript")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_GET

    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def send(port, case):
    """Return the response status, or the error name."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"host": "waf.test", "user-agent": "Mozilla/5.0", **case.get("headers", {})}
    body = case.get("body", "").encode() or None
    try:
        if "body_bytes" in case:
            size = case["body_bytes"]
            # An oversized body is refused from its declared length; sending
            # it would only race the closing connection.
            if size > 1 << 20:
                connection.putrequest(case["method"], case["path"], skip_host=True)
                for name, value in {**headers, "content-length": str(size)}.items():
                    connection.putheader(name, value)
                connection.endheaders()
                return connection.getresponse().status
            body = b"a" * size
        connection.request(case.get("method", "GET"), case["path"], body=body, headers=headers)
        return connection.getresponse().status
    except OSError as error:
        return type(error).__name__
    finally:
        connection.close()


def run(binary, upstream_port, cases, layout, frameworks=False, setup=None, monitor=None):
    port = free_port()
    with tempfile.TemporaryDirectory() as directory:
        config = pathlib.Path(directory) / "waf.yml"
        site = {"name": "test", "listen": f"127.0.0.1:{port}", "upstream": f"http://127.0.0.1:{upstream_port}"}
        extra = {"frameworks_dir": str(layout / "frameworks")} if frameworks else {}
        events = pathlib.Path(directory) / "events.jsonl"
        if monitor:
            extra["log"] = {"file": str(events)}
        config.write_text(json.dumps({
            **extra,
            "sites": [site],
            "rules_dir": str(layout),
            "mode": "block",
            "rate_limit": {"enabled": False},
            "limits": {"max_body_bytes": 10 << 20},
        }), encoding="utf-8")
        engine = subprocess.Popen([binary, str(config)])
        try:
            deadline = time.monotonic() + 30
            while True:
                if engine.poll() is not None:
                    sys.exit("the engine refused to start with these rules")
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        sys.exit("the engine did not start listening")
                    time.sleep(0.2)
            failures = 0
            if setup:
                setup(port)
            for label, expected, case in cases:
                status = send(port, case)
                blocked = status in (403, 413)
                if (expected == "block" and not blocked) or (expected == "allow" and status != 200):
                    failures += 1
                    print(f"FAIL {label}: expected {expected}, got {status}: {case}")
            if monitor:
                deadline = time.monotonic() + 5
                paths = []
                while time.monotonic() < deadline:
                    if events.exists():
                        lines = events.read_text(encoding="utf-8").split("\n")[:-1]
                        paths = [
                            event["path"]
                            for event in map(json.loads, lines)
                            if event["rule"] == monitor["rule"]
                        ]
                    if monitor["path"] in paths:
                        break
                    time.sleep(0.05)
                if paths != [monitor["path"]]:
                    failures += 1
                    print(f'FAIL {monitor["rule"]}: expected one event on {monitor["path"]}, got {paths}')
            return failures
        finally:
            engine.kill()
            engine.wait()


def read_script(version):
    """Fetch the version script through the engine so it can read the body."""
    def fetch(port):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", f"/_next/static/chunks/v-{version}.js", headers={"host": "waf.test", "user-agent": "Mozilla/5.0"})
        connection.getresponse().read()
        connection.close()
    return fetch


def scoped_by_version(binary, upstream, layout):
    """A playbook runs only for a version its advisory affects."""
    # GHSA-f82v-jwr5-mffw (CVE-2025-29927) affects 15.0.0 up to 15.2.3.
    attack = {"path": "/", "headers": {"x-middleware-subrequest": "middleware"}}
    failures = 0
    for version, expected in (("15.1.0", "block"), ("15.2.3", "allow"), ("99.0.0", "allow")):
        failures += run(binary, upstream, [(f"version {version}", expected, attack)], layout, frameworks=True, setup=read_script(version))
    return failures, 3


def main(layout):
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    upstream = server.server_address[1]

    general = load("tests/requests.yaml")
    cases = [("general", kind, case) for kind in ("block", "allow") for case in general[kind]]
    failures, total = run(binary, upstream, cases, layout), len(cases)

    for framework in load("manifest.yaml")["frameworks"]:
        cases = [
            (entry["advisory"], kind, case)
            for entry in load(f"rules/{framework}/protections.yaml")["protections"]
            for kind in ("block", "allow")
            for case in entry["tests"][kind]
        ]
        # Ordinary traffic must pass with the framework's checks on as well.
        cases += [(framework, "allow", case) for case in general["allow"]]
        # A playbook bans the visitor it stops, and every request here comes
        # from one address: the requests that must pass go first.
        cases.sort(key=lambda case: case[1] == "block")
        failures += run(binary, upstream, cases, layout, frameworks=True)
        total += len(cases)

        extra = root / "rules" / framework / "tests.yaml"
        if extra.exists():
            checks = yaml.safe_load(extra.read_text(encoding="utf-8"))
            allowed = [(f"{framework} playbooks", "allow", case) for case in checks.get("allow", []) for _ in range(case.get("repeat", 1))]
            failures += run(binary, upstream, allowed, layout, frameworks=True)
            total += len(allowed)
            for monitor in checks.get("monitor", []):
                cases = [
                    (monitor["rule"], "allow", step)
                    for step in monitor["steps"]
                    for _ in range(step.get("repeat", 1))
                ]
                failures += run(binary, upstream, cases, layout, frameworks=True, monitor=monitor)
                total += len(cases) + 1
            # A playbook bans the visitor it stops, so each attack gets a fresh
            # engine. A case with `steps` sends them in order and judges the last.
            for case in checks.get("block", []):
                steps = [
                    step for step in (case.get("steps") or [case])
                    for _ in range(step.get("repeat", 1))
                ]
                labelled = [(case.get("name", "setup"), "any", step) for step in steps[:-1]]
                labelled.append((case.get("name", f"{framework} playbooks"), "block", steps[-1]))
                failures += run(binary, upstream, labelled, layout, frameworks=True)
                total += 1

    scoped_failures, scoped_total = scoped_by_version(binary, upstream, layout)
    failures += scoped_failures
    total += scoped_total

    server.shutdown()
    print(f"{total - failures}/{total} requests behaved as expected")
    sys.exit(bool(failures))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        layout = pathlib.Path(directory)
        materialize(load("manifest.yaml"), layout)
        main(layout)

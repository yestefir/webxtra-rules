"""Replay the example requests against a built engine: test_engine.py <waf binary>."""
import http.client
import http.server
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time

import yaml

root = pathlib.Path(__file__).resolve().parent.parent


def load(path):
    return yaml.safe_load((root / path).read_text(encoding="utf-8"))


class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.rfile.read(int(self.headers.get("content-length") or 0))
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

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


def run(binary, upstream_port, rule_packs, cases, playbooks=None):
    port = free_port()
    with tempfile.TemporaryDirectory() as directory:
        config = pathlib.Path(directory) / "waf.yml"
        site = {"name": "test", "listen": f"127.0.0.1:{port}", "upstream": f"http://127.0.0.1:{upstream_port}"}
        if rule_packs:
            site["rule_packs"] = rule_packs
        extra = {"playbooks_dir": str(playbooks)} if playbooks else {}
        config.write_text(json.dumps({
            **extra,
            "sites": [site],
            "rules_dir": str(root / "rules" / "general"),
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
            for label, expected, case in cases:
                status = send(port, case)
                blocked = status in (403, 413)
                if (expected == "block" and not blocked) or (expected == "allow" and status != 200):
                    failures += 1
                    print(f"FAIL {label}: expected {expected}, got {status}: {case}")
            return failures
        finally:
            engine.kill()
            engine.wait()


def main():
    binary = str(pathlib.Path(sys.argv[1]).resolve())
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    upstream = server.server_address[1]

    general = load("tests/requests.yaml")
    cases = [("general", kind, case) for kind in ("block", "allow") for case in general[kind]]
    failures, total = run(binary, upstream, [], cases), len(cases)

    for framework, spec in load("manifest.yaml")["frameworks"].items():
        cases = [
            (entry["advisory"], kind, case)
            for entry in load(f"rules/{framework}/protections.yaml")["protections"]
            for kind in ("block", "allow")
            for case in entry["tests"][kind]
        ]
        # Ordinary traffic must pass with the framework's checks on as well.
        cases += [(framework, "allow", case) for case in general["allow"]]
        playbooks = None
        if spec.get("playbooks"):
            # A playbook bans the visitor it stops, and every request here comes
            # from one address: the requests that must pass go first.
            cases.sort(key=lambda case: case[1] == "block")
            playbooks = root / "rules" / framework / "playbooks"
        failures += run(binary, upstream, [framework], cases, playbooks)
        total += len(cases)

    server.shutdown()
    print(f"{total - failures}/{total} requests behaved as expected")
    sys.exit(bool(failures))


main()

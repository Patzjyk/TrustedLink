#!/usr/bin/env python3
"""Independent verifier as a small local web service (for the demo page).

It is a SEPARATE process with no access to TrustedLink's database or code: it
only downloads the public evidence and runs tools/verify_link.py,
tools/trusted_lists.py and tools/log_monitor.py on it. In a real deployment
this would be run by anyone else (a browser extension, a university, a CERT).

    python tools/verifier_web.py --port 8001 [--test-lotl | --trust-anchor root.pem]

POST /verify       {"short_url": "..."}       full check of a live link
POST /verify-file  {"jades": {...}}          offline check of a saved JAdES file
POST /monitor      {"base_url": "..."}        transparency log consistency check
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools import log_monitor, verify_link  # noqa: E402

LINE = re.compile(r"^\[(.{4})\] (.*)$")
STATUS = {" OK ": "ok", "FAIL": "fail", "WARN": "warn", "INFO": "info"}


class Config:
    trusted_lists = None
    anchors: list = []
    anchor_label = ""
    state_dir = "var/verifier"
    allowed_hosts: list[str] = []  # host suffixes the verifier may contact; empty = any
    repin_on_key_change = False


def _check_target(url: str) -> None:
    """On a public deployment only fetch from the configured hosts (no open proxy)."""
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("only http(s) URLs can be verified")
    host = parts.hostname.lower()
    if Config.allowed_hosts and not any(host == h.lstrip(".") or host.endswith("." + h.lstrip(".")) for h in Config.allowed_hosts):
        raise ValueError(f"this verifier only checks links on: {', '.join(Config.allowed_hosts)}")


def _checks(out: str) -> list[dict]:
    result = []
    for line in out.splitlines():
        match = LINE.match(line)
        if match:
            result.append({"status": STATUS.get(match.group(1), "info"), "text": match.group(2)})
    return result


def _pinned_log_key(base_url: str, report) -> bytes | None:
    """Trust on first use: the log key is fetched once and then pinned in a file."""
    os.makedirs(Config.state_dir, exist_ok=True)
    path = os.path.join(Config.state_dir, re.sub(r"[^A-Za-z0-9]", "_", base_url) + ".logkey.pem")
    if not os.path.exists(path):
        status, _, body = verify_link.http_get(f"{base_url}/api/v1/log/key")
        if status != 200:
            return None
        with open(path, "wb") as handle:
            handle.write(body)
        report.info("log key fetched now and pinned for later checks (trust on first use)")
    with open(path, "rb") as handle:
        pinned = handle.read()
    if Config.repin_on_key_change:
        status, _, current = verify_link.http_get(f"{base_url}/api/v1/log/key")
        if status == 200 and current.strip() != pinned.strip():
            with open(path, "wb") as handle:
                handle.write(current)
            state = path.replace(".logkey.pem", ".sth.json")
            if os.path.exists(state):
                os.remove(state)
            report.warn("the service now presents a NEW log key (log reset or replaced); "
                        "re-pinned it because this hosted demo restarts with an empty log")
            return current
    return pinned


def verify_url(short_url: str) -> dict:
    _check_target(short_url)
    out = io.StringIO()
    report = verify_link.Report(out)
    for label in ([Config.anchor_label] if Config.anchor_label else []):
        report.info(label)
    for source in (Config.trusted_lists.sources if Config.trusted_lists else []):
        report.info(f"trusted list: {source}")
    base_url, code = verify_link.split_short_url(short_url)
    status, _, body = verify_link.http_get(f"{base_url}/api/v1/links/{code}/evidence")
    if status != 200:
        report.fail(f"the service gives no evidence for this link (HTTP {status})")
        return {"result": "NOT VERIFIED", "checks": _checks(out.getvalue())}
    evidence = json.loads(body)
    payload = verify_link.verify(evidence, report, code, Config.anchors, [], short_url.rstrip("/"),
                                 trusted_lists=Config.trusted_lists)
    if evidence.get("jades"):
        verify_link.check_log(evidence.get("log"), evidence["jades"], _pinned_log_key(base_url, report), report)
    if payload is not None:
        verify_link.check_redirect(base_url, payload["short_code"], payload, report)
    return {"result": "NOT VERIFIED" if report.failed else "VERIFIED", "checks": _checks(out.getvalue()),
            "evidence": evidence}


def verify_file(document: dict) -> dict:
    out = io.StringIO()
    report = verify_link.Report(out)
    report.info("offline check of the file only: TrustedLink is not contacted")
    verify_link.verify_jades_document(document, report, anchors=Config.anchors, trusted_lists=Config.trusted_lists)
    return {"result": "NOT VERIFIED" if report.failed else "VERIFIED", "checks": _checks(out.getvalue())}


def monitor(base_url: str) -> dict:
    _check_target(base_url)
    out = io.StringIO()
    report = verify_link.Report(out)
    key = _pinned_log_key(base_url, report)
    state = os.path.join(Config.state_dir, re.sub(r"[^A-Za-z0-9]", "_", base_url) + ".sth.json")
    old = json.load(open(state, encoding="utf-8")) if os.path.exists(state) else None
    new = log_monitor.check(base_url, key, old, report)
    if new is not None and not report.failed:
        with open(state, "w", encoding="utf-8") as handle:
            json.dump(new, handle)
    return {"result": "MISBEHAVIOUR DETECTED" if report.failed else "CONSISTENT", "checks": _checks(out.getvalue())}


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, data: dict) -> None:
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802 - CORS preflight
        self._send(204, {})

    def do_GET(self):  # noqa: N802
        self._send(200, {"service": "independent TrustedLink verifier", "endpoints": ["/verify", "/verify-file", "/monitor"]})

    def do_POST(self):  # noqa: N802
        try:
            request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if self.path == "/verify":
                self._send(200, verify_url(request["short_url"]))
            elif self.path == "/verify-file":
                self._send(200, verify_file(request["jades"]))
            elif self.path == "/monitor":
                self._send(200, monitor(request["base_url"].rstrip("/")))
            else:
                self._send(404, {"error": "not found"})
        except Exception as error:  # noqa: BLE001 - report every problem to the page
            self._send(200, {"result": "ERROR", "checks": [{"status": "fail", "text": f"{type(error).__name__}: {error}"}]})

    def log_message(self, *args):
        pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1", help="0.0.0.0 to serve publicly")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8001)))
    parser.add_argument("--allow-host", action="append", default=[h for h in os.environ.get("VERIFIER_ALLOWED_HOSTS", "").split(",") if h],
                        help="only verify links on this host or its subdomains (repeatable)")
    parser.add_argument("--repin-on-key-change", action="store_true",
                        help="accept a new log key with a warning (hosted demo that restarts with an empty log)")
    parser.add_argument("--test-lotl", action="store_true", help="Estonian TEST trusted list (Smart-ID DEMO)")
    parser.add_argument("--trust-anchor", help="PEM root certificate to trust (simulated QTSP in the demo)")
    parser.add_argument("--state-dir", default="var/verifier")
    args = parser.parse_args(argv)
    Config.state_dir = args.state_dir
    Config.allowed_hosts = args.allow_host
    Config.repin_on_key_change = args.repin_on_key_change
    if args.test_lotl:
        from tools import trusted_lists
        Config.trusted_lists = trusted_lists.load_lotl(
            verify_link.TEST_LOTL, trusted_lists.load_certificates(verify_link.TEST_LOTL_SIGNER))
        print("trusted lists:", *Config.trusted_lists.sources, sep="\n  ")
    elif args.trust_anchor:
        Config.anchors = verify_link.load_pem_bundle(args.trust_anchor)
        Config.anchor_label = "trust anchor: SIMULATED QTSP root (demo mode, not an EU trusted list)"
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"independent verifier on http://{args.host}:{args.port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())

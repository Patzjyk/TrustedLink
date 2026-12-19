#!/usr/bin/env python3
"""Monitor the TrustedLink transparency log: detect deleted or rewritten links.

Run it regularly (e.g. daily, by anyone: a university, a journalist, a CERT).
It keeps the last signed tree head (STH) it has seen and checks that the new
one is signed by the pinned log key and is an append-only extension of the old
one (RFC 6962 consistency proof). If the service removed, changed or reordered
any logged link, no valid proof exists and the monitor reports it.

    python tools/log_monitor.py https://link.example --log-key log.pem --state sth.json

Exit code: 0 consistent, 1 misbehaviour detected, 2 usage or network error.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tools import merkle  # noqa: E402
from tools.verify_link import Report, canonical_json, check_rfc3161, http_get  # noqa: E402


def sth_bytes(head: dict) -> bytes:
    return canonical_json({k: head[k] for k in ("log", "tree_size", "root_hash", "timestamp")})


def check(base_url: str, log_key_pem: bytes, old: dict | None, report: Report, fetch=http_get) -> dict | None:
    status, _, body = fetch(f"{base_url}/api/v1/log/sth")
    if status != 200:
        report.fail(f"cannot get the signed tree head: HTTP {status}")
        return None
    new = json.loads(body)
    try:
        load_pem_public_key(log_key_pem).verify(base64.b64decode(new["signature"]), sth_bytes(new))
    except (InvalidSignature, ValueError, KeyError):
        report.fail("the tree head is NOT signed by the pinned log key")
        return None
    report.ok(f"tree head of size {new['tree_size']} signed by the pinned log key ({new['timestamp']})")
    if new.get("tsa_token"):
        check_rfc3161(sth_bytes(new), new["tsa_token"], report, "this tree head")
    if old is None:
        report.info("first run: tree head stored")
        return new
    if new["tree_size"] < old["tree_size"]:
        report.fail(f"the log SHRANK from {old['tree_size']} to {new['tree_size']} entries")
        return None
    if new["tree_size"] == old["tree_size"]:
        if new["root_hash"] != old["root_hash"]:
            report.fail("same size, different root: the log history was REWRITTEN")
            return None
        report.ok("no new entries; history unchanged")
        return new
    status, _, body = fetch(f"{base_url}/api/v1/log/consistency?first={old['tree_size']}&second={new['tree_size']}")
    if status != 200:
        report.fail(f"the service did not provide a consistency proof (HTTP {status})")
        return None
    proof = [base64.b64decode(p) for p in json.loads(body)["consistency_proof"]]
    if not merkle.verify_consistency(old["tree_size"], new["tree_size"], proof,
                                     base64.b64decode(old["root_hash"]), base64.b64decode(new["root_hash"])):
        report.fail("consistency proof FAILED: entries were removed or changed since the last run")
        return None
    report.ok(f"append-only: the {old['tree_size']} earlier entries are unchanged, "
              f"{new['tree_size'] - old['tree_size']} new")
    return new


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("base_url")
    parser.add_argument("--log-key", required=True, help="pinned PEM public key of the log")
    parser.add_argument("--state", required=True, help="file with the last seen tree head (created if missing)")
    args = parser.parse_args(argv)
    try:
        key = open(args.log_key, "rb").read()
        old = json.load(open(args.state, encoding="utf-8")) if os.path.exists(args.state) else None
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    report = Report()
    try:
        new = check(args.base_url.rstrip("/"), key, old, report)
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if new is not None and not report.failed:
        with open(args.state, "w", encoding="utf-8") as handle:
            json.dump(new, handle)
    print("RESULT:", "MISBEHAVIOUR DETECTED" if report.failed else "CONSISTENT")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())

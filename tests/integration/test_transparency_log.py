"""Public append-only transparency log (CT-style Merkle tree)."""
import io
import json

from cryptography.hazmat.primitives import serialization
from sqlalchemy import select

from backend.app.models import LogEntry, TreeHead
from tests.conftest import LOG_KEY
from tests.integration.helpers import create_active
from tools import log_monitor, merkle, verify_link

LOG_KEY_PEM = LOG_KEY.public_key().public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)


def evidence(client, code):
    return client.get(f"/api/v1/links/{code}/evidence").json()


def run_log_check(ev, key=LOG_KEY_PEM):
    out = io.StringIO()
    report = verify_link.Report(out)
    head = verify_link.check_log(ev["log"], ev["jades"], key, report)
    return report, out.getvalue(), head


def test_each_signed_link_is_appended_with_a_signed_time_stamped_tree_head(client, db):
    codes = [create_active(client)["short_code"] for _ in range(3)]
    entries = db.scalars(select(LogEntry).order_by(LogEntry.index)).all()
    assert [e.index for e in entries] == [0, 1, 2]
    heads = db.scalars(select(TreeHead).order_by(TreeHead.tree_size)).all()
    assert [h.tree_size for h in heads] == [1, 2, 3]
    assert all(h.tsa_token for h in heads)
    sth = client.get("/api/v1/log/sth").json()
    assert sth["tree_size"] == 3
    assert client.get("/api/v1/log/key").text == LOG_KEY_PEM.decode()
    assert len(client.get("/api/v1/log/entries").json()) == 3
    assert codes[0] in client.get("/api/v1/log/entries").json()[0]["leaf_input"]


def test_verifier_checks_inclusion_signature_and_time_stamp(client):
    codes = [create_active(client)["short_code"] for _ in range(5)]
    report, text, head = run_log_check(evidence(client, codes[2]))
    assert not report.failed, text
    assert "entry #2 of the transparency log (tree of 5" in text
    assert "signed by the pinned log key" in text
    assert "this tree head existed at" in text


def test_verifier_detects_proof_for_another_signature(client):
    first, second = (create_active(client)["short_code"] for _ in range(2))
    ev = evidence(client, first)
    ev["log"] = evidence(client, second)["log"]
    report, text, _ = run_log_check(ev)
    assert report.failed and "different signature" in text


def test_verifier_detects_forged_tree_head(client):
    code = create_active(client)["short_code"]
    ev = evidence(client, code)
    ev["log"]["tree_head"]["timestamp"] = "2020-01-01T00:00:00Z"  # back-dated
    report, text, _ = run_log_check(ev)
    assert report.failed and "NOT valid for the pinned log key" in text


def test_unpinned_log_key_is_reported(client):
    code = create_active(client)["short_code"]
    report, text, _ = run_log_check(evidence(client, code), key=None)
    assert not report.failed and "tree head signature NOT checked" in text


def test_consistency_proofs_from_the_api(client):
    for _ in range(6):
        create_active(client)
    heads = {n: client.get(f"/api/v1/log/sth/{n}").json() for n in (2, 6)}
    proof = client.get("/api/v1/log/consistency", params={"first": 2, "second": 6}).json()["consistency_proof"]
    import base64
    assert merkle.verify_consistency(2, 6, [base64.b64decode(p) for p in proof],
                                     base64.b64decode(heads[2]["root_hash"]), base64.b64decode(heads[6]["root_hash"]))


def _monitor(client, old):
    def fetch(url, follow_redirects=True):
        response = client.get(url.replace("http://testserver", ""))
        return response.status_code, dict(response.headers), response.content
    out = io.StringIO()
    report = verify_link.Report(out)
    new = log_monitor.check("http://testserver", LOG_KEY_PEM, old, report, fetch=fetch)
    return report, out.getvalue(), new


def test_monitor_accepts_append_only_growth(client):
    create_active(client)
    _, _, state = _monitor(client, None)
    create_active(client)
    create_active(client)
    report, text, state = _monitor(client, state)
    assert not report.failed, text
    assert "append-only: the 1 earlier entries are unchanged, 2 new" in text


def test_monitor_detects_rewritten_history(client, db):
    """The operator deletes the log and rebuilds it without one link (e.g. to hide it)."""
    for _ in range(3):
        create_active(client)
    _, _, state = _monitor(client, None)  # an outsider stored the STH of size 3

    hidden = db.scalar(select(LogEntry).where(LogEntry.index == 1))
    kept = db.scalars(select(LogEntry).where(LogEntry.index != 1).order_by(LogEntry.index)).all()
    db.query(TreeHead).delete()
    db.query(LogEntry).delete()
    db.flush()
    from datetime import datetime, timezone
    from backend.app.services import transparency_log
    for i, entry in enumerate(kept):
        db.add(LogEntry(index=i, link_id=entry.link_id, leaf_input=entry.leaf_input,
                        leaf_hash=entry.leaf_hash, logged_at=datetime.now(timezone.utc)))
    db.flush()
    transparency_log._publish_tree_head(db, None)
    create_active(client)  # the log grows back to the old size...
    assert hidden is not None
    report, text, _ = _monitor(client, state)
    assert report.failed and "history was REWRITTEN" in text

    create_active(client)  # ...and past it
    report, text, _ = _monitor(client, state)
    assert report.failed and "consistency proof FAILED" in text

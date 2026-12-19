"""Public append-only transparency log of signed links (Certificate-Transparency style).

Every activated link is appended as a leaf. After each append the service
publishes a signed tree head (STH): tree size, Merkle root, time, Ed25519
signature of the log key and, when a TSA is configured, an RFC 3161
time-stamp over the STH from an external TSA.

What it adds to the per-link signatures:
* the service cannot silently delete or replace a link: anyone who kept an
  older STH asks for a consistency proof (tools/log_monitor.py), and a
  rewritten history cannot produce one;
* the service cannot show different link sets to different people without
  signing two conflicting STHs, which is publicly provable misbehaviour;
* the external time-stamp on each STH stops the operator from back-dating a
  forked log.

Leaf input (canonical JSON, see leaf_input()):
    {"jades_sha256": BASE64URL(SHA-256(protected "." payload "." signature)),
     "short_code": ..., "short_url": ..., "v": 1}
The hash covers the JAdES core signature (level B-B), which never changes when
the signature is later augmented to B-T/B-LT.
"""
import base64
import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models import Link, LogEntry, TreeHead
from backend.app.services import jades, timestamp
from tools import merkle

log = logging.getLogger(__name__)
_ROOT = Path(__file__).resolve().parents[3]
_key: Ed25519PrivateKey | None = None
LOG_NAME = "TrustedLink"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _canonical(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ------------------------------------------------------------------ log key

def signing_key() -> Ed25519PrivateKey:
    global _key
    if _key is None:
        path = Path(settings.LOG_SIGNING_KEY)
        path = path if path.is_absolute() else _ROOT / path
        if path.exists():
            _key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        else:
            _key = Ed25519PrivateKey.generate()
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
            path.chmod(0o600)
            log.warning("Generated a new transparency log key at %s", path)
    return _key


def set_signing_key(key: Ed25519PrivateKey | None) -> None:
    global _key
    _key = key


def public_key_pem() -> str:
    return signing_key().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


# ------------------------------------------------------------------ entries

def jades_core_hash(document: dict) -> bytes:
    core = f"{document['protected']}.{document['payload']}.{document['signature']}".encode("ascii")
    return hashlib.sha256(core).digest()


def leaf_input(link: Link) -> bytes:
    document = json.loads(link.signature.jades)
    return _canonical({
        "v": 1,
        "short_code": link.short_code,
        "short_url": link.short_url,
        "jades_sha256": jades.b64url(jades_core_hash(document)),
    })


def sth_bytes(tree_size: int, root_hash: bytes, stamp: str) -> bytes:
    return _canonical({"log": LOG_NAME, "tree_size": tree_size, "root_hash": b64(root_hash), "timestamp": stamp})


def append(db: Session, link: Link, trust_services=None) -> LogEntry:
    """Append *link* (once) and publish a new signed tree head."""
    existing = db.scalar(select(LogEntry).where(LogEntry.link_id == link.id))
    if existing is not None:
        return existing
    # Serialise appends: lock the newest tree head row (PostgreSQL) so indexes stay gap-free.
    db.execute(select(TreeHead).order_by(TreeHead.tree_size.desc()).limit(1).with_for_update())
    index = db.scalar(select(func.count()).select_from(LogEntry))
    data = leaf_input(link)
    entry = LogEntry(index=index, link_id=link.id, leaf_input=data.decode("utf-8"),
                     leaf_hash=merkle.leaf_hash(data), logged_at=datetime.now(timezone.utc))
    db.add(entry)
    db.flush()
    _publish_tree_head(db, trust_services)
    db.commit()
    return entry


def leaves(db: Session, tree_size: int | None = None) -> list[bytes]:
    query = select(LogEntry.leaf_hash).order_by(LogEntry.index)
    if tree_size is not None:
        query = query.limit(tree_size)
    return list(db.scalars(query))


def _publish_tree_head(db: Session, trust_services) -> TreeHead:
    hashes = leaves(db)
    root_hash = merkle.root(hashes)
    stamp = jades.format_time(datetime.now(timezone.utc))
    data = sth_bytes(len(hashes), root_hash, stamp)
    token = None
    if trust_services is not None:
        try:
            token = trust_services.timestamp(data)
        except timestamp.TimestampError as error:
            log.warning("Tree head %s not time-stamped: %s", len(hashes), error.reason)
    head = TreeHead(tree_size=len(hashes), root_hash=root_hash, timestamp=stamp,
                    signature=signing_key().sign(data), tsa_token=token)
    db.add(head)
    db.flush()
    return head


# ------------------------------------------------------------------ queries

def head_json(head: TreeHead) -> dict:
    return {
        "log": LOG_NAME,
        "tree_size": head.tree_size,
        "root_hash": b64(head.root_hash),
        "timestamp": head.timestamp,
        "signature": b64(head.signature),
        "tsa_token": b64(head.tsa_token) if head.tsa_token else None,
    }


def latest_head(db: Session) -> TreeHead | None:
    return db.scalar(select(TreeHead).order_by(TreeHead.tree_size.desc()).limit(1))


def head_of_size(db: Session, tree_size: int) -> TreeHead | None:
    return db.get(TreeHead, tree_size)


def inclusion(db: Session, link: Link, tree_size: int | None = None) -> dict | None:
    entry = db.scalar(select(LogEntry).where(LogEntry.link_id == link.id))
    if entry is None:
        return None
    head = head_of_size(db, tree_size) if tree_size else latest_head(db)
    if head is None or head.tree_size <= entry.index:
        return None
    proof = merkle.inclusion_proof(entry.index, leaves(db, head.tree_size))
    return {
        "leaf_index": entry.index,
        "leaf_input": entry.leaf_input,
        "inclusion_proof": [b64(p) for p in proof],
        "tree_head": head_json(head),
    }


def consistency(db: Session, first: int, second: int) -> list[str]:
    hashes = leaves(db, second)
    if len(hashes) < second:
        raise ValueError("tree size not available")
    return [b64(p) for p in merkle.consistency_proof(first, hashes)]

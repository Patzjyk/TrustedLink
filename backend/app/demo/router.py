"""One-page demonstration (enabled only with DEMO_MODE=true, never in production).

/demo                       the page (backend/app/templates/demo.html)
/demo/config                where the independent verifier runs, which mode
/demo/device-text/{code}    what the signer's Smart-ID app shows before PIN2
/demo/attack/...            simulated attacks by someone with database access,
                            to show that they are detected
"""
import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.database.session import get_db
from backend.app.models import Link, LogEntry, TreeHead
from backend.app.services import jades, transparency_log
from backend.app.services.url_shortener import confirmation_texts

router = APIRouter(prefix="/demo", tags=["Demo (DEMO_MODE only)"], include_in_schema=False)
_PAGE = Path(__file__).resolve().parents[1] / "templates" / "demo.html"


def _link(db: Session, code: str) -> Link:
    link = db.scalar(select(Link).where(Link.short_code == code))
    if link is None:
        raise HTTPException(404, "Link not found")
    return link


@router.get("", response_class=HTMLResponse)
def page():
    return _PAGE.read_text(encoding="utf-8")


@router.get("/config")
def config():
    return {"verifier_url": settings.DEMO_VERIFIER_URL, "provider": settings.DEMO_PROVIDER,
            "public_base_url": settings.PUBLIC_BASE_URL}


@router.get("/device-text/{code}")
def device_text(code: str, db: Session = Depends(get_db)):
    confirmation, short = confirmation_texts(_link(db, code))
    return {"confirmation_message": confirmation, "fallback_text": short}


@router.post("/attack/change-url/{code}")
def attack_change_url(code: str, db: Session = Depends(get_db)):
    """Insider rewrites the destination in the database (without the signer's key)."""
    link = _link(db, code)
    link.original_url = "https://evil.example/login"
    db.commit()
    return {"done": "destination changed in the database to https://evil.example/login"}


@router.post("/attack/forge-signature/{code}")
def attack_forge_signature(code: str, db: Session = Depends(get_db)):
    """Insider changes the destination AND re-signs a complete, valid JAdES file with a
    self-made certificate that claims to be qualified (but is not in any EU trusted list)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from tests.fakes import attacker_key_and_certificate

    link = _link(db, code)
    signature = link.signature
    key, certificate = attacker_key_and_certificate()
    document = json.loads(signature.signed_payload)
    document["original_url"] = "https://evil.example/login"
    payload = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    header = jades.protected_header(certificate, datetime.now(timezone.utc))
    value = key.sign(jades.signing_input(header, payload), padding.PSS(padding.MGF1(hashes.SHA512()), 64), hashes.SHA512())
    link.original_url = document["original_url"]
    signature.signed_payload = payload.decode()
    signature.signature_value = value
    signature.certificate = certificate
    signature.jades = jades.dumps(jades.assemble(header, payload, value))
    signature.jades_level = "B-B"
    db.commit()
    return {"done": "destination changed and re-signed with a self-made 'qualified' certificate"}


@router.post("/attack/rewrite-log/{code}")
def attack_rewrite_log(code: str, db: Session = Depends(get_db)):
    """Operator rebuilds the transparency log without this link, to hide it."""
    link = _link(db, code)
    if db.bind.dialect.name == "postgresql":
        db.execute(text("ALTER TABLE log_entries DISABLE TRIGGER log_entries_append_only"))
        db.execute(text("ALTER TABLE tree_heads DISABLE TRIGGER tree_heads_append_only"))
    kept = [e for e in db.scalars(select(LogEntry).order_by(LogEntry.index)) if e.link_id != link.id]
    rows = [(e.link_id, e.leaf_input, e.leaf_hash, e.logged_at) for e in kept]
    db.query(TreeHead).delete()
    db.query(LogEntry).delete()
    db.flush()
    for i, (link_id, leaf_input, leaf_hash, logged_at) in enumerate(rows):
        db.add(LogEntry(index=i, link_id=link_id, leaf_input=leaf_input, leaf_hash=leaf_hash, logged_at=logged_at))
    db.flush()
    if rows:
        transparency_log._publish_tree_head(db, None)
    if db.bind.dialect.name == "postgresql":
        db.execute(text("ALTER TABLE log_entries ENABLE TRIGGER log_entries_append_only"))
        db.execute(text("ALTER TABLE tree_heads ENABLE TRIGGER tree_heads_append_only"))
    db.commit()
    return {"done": f"log rebuilt without {code}: {len(rows)} entries remain"}

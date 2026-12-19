"""Public transparency log API (read-only), modelled on Certificate Transparency."""
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.database.session import get_db
from backend.app.models import LogEntry
from backend.app.services import transparency_log

router = APIRouter(prefix="/log", tags=["Transparency log"])
MAX_ENTRIES = 1000


def _not_found(message: str) -> HTTPException:
    return HTTPException(status_code=404, detail={"reason": "not_found", "message": message})


@router.get("/key", response_class=PlainTextResponse, summary="Public key that signs the tree heads (PEM)")
def get_log_key():
    return transparency_log.public_key_pem()


@router.get("/sth", summary="Latest signed tree head")
def get_latest_sth(db: Session = Depends(get_db)):
    head = transparency_log.latest_head(db)
    if head is None:
        raise _not_found("The log is empty.")
    return transparency_log.head_json(head)


@router.get("/sth/{tree_size}", summary="Signed tree head of a given size")
def get_sth(tree_size: int, db: Session = Depends(get_db)):
    head = transparency_log.head_of_size(db, tree_size)
    if head is None:
        raise _not_found("No tree head of this size.")
    return transparency_log.head_json(head)


@router.get("/consistency", summary="Consistency proof between two tree sizes (RFC 6962)")
def get_consistency(first: int = Query(..., ge=1), second: int = Query(..., ge=1), db: Session = Depends(get_db)):
    if first > second:
        raise HTTPException(status_code=422, detail={"reason": "invalid_range", "message": "first > second"})
    try:
        proof = transparency_log.consistency(db, first, second)
    except ValueError:
        raise _not_found("Tree size not available.")
    return {"first": first, "second": second, "consistency_proof": proof}


@router.get("/entries", summary="Log entries (leaf inputs) in index order")
def get_entries(start: int = Query(0, ge=0), count: int = Query(100, ge=1, le=MAX_ENTRIES),
                db: Session = Depends(get_db)):
    rows = db.scalars(select(LogEntry).where(LogEntry.index >= start).order_by(LogEntry.index).limit(count))
    return [{"leaf_index": r.index, "leaf_input": r.leaf_input, "logged_at": r.logged_at} for r in rows]

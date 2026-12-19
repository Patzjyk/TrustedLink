"""Retry raising JAdES signatures to B-T / B-LT (e.g. after a TSA or OCSP outage).

    python -m backend.app.tasks.augment_signatures
"""
from sqlalchemy import or_, select

from backend.app.database.connection import SessionLocal
from backend.app.integrations.trust_services import get_trust_services
from backend.app.models import Signature
from backend.app.services.augmentation import augment


def main() -> None:
    services = get_trust_services()
    if services is None:
        print("TSA_URL is not configured; nothing to do.")
        return
    with SessionLocal() as db:
        pending = db.scalars(select(Signature).where(
            Signature.signature_format == "jades",
            or_(Signature.jades_level.is_(None), Signature.jades_level != "B-LT"),
        )).all()
        for signature in pending:
            print(f"link {signature.link_id}: {augment(db, signature, services)}")


if __name__ == "__main__":
    main()

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from backend.app.models import Link
from tests.integration.helpers import create, create_active


# ---------- creating active links ----------

def test_active_link_has_short_url_and_signer(client):
    data = create_active(client)
    assert data["original_url"] == "https://www.taltech.ee/"
    assert len(data["short_code"]) == 8
    assert data["short_url"].endswith("/" + data["short_code"])
    assert data["expires_at"] is None
    assert data["signer"] == {"name": "MARI MAASIKAS", "country": "EE"}


def test_timestamps_are_returned_in_utc(client):
    data = create_active(client, expires_in_days=1)
    assert datetime.fromisoformat(data["created_at"]).utcoffset() == timedelta(0)
    assert datetime.fromisoformat(data["expires_at"]).utcoffset() == timedelta(0)


def test_created_url_is_normalized(client):
    data = create_active(client, url="  HTTPS://WWW.TALTECH.EE  ")
    assert data["original_url"] == "https://www.taltech.ee/"


def test_create_link_with_expiration(client):
    data = create_active(client, expires_in_days=7)
    expires = datetime.fromisoformat(data["expires_at"])
    assert timedelta(days=6, hours=23) < expires - datetime.now(timezone.utc) <= timedelta(days=7)


def test_private_address_is_rejected_with_reason(client, signature_provider):
    response = create(client, url="http://169.254.169.254/latest/meta-data/")
    assert response.status_code == 422
    assert response.json()["detail"]["reason"] == "private_address"
    assert signature_provider.started == []  # nobody is asked to sign an invalid URL


def test_invalid_expiration_is_rejected(client):
    assert create(client, expires_in_days=0).status_code == 422
    assert create(client, expires_in_days=1000).status_code == 422


# ---------- GET /api/v1/links/{code} ----------

def test_get_link_info(client):
    code = create_active(client)["short_code"]
    response = client.get(f"/api/v1/links/{code}")
    assert response.status_code == 200
    assert response.json()["original_url"] == "https://www.taltech.ee/"


def test_get_unknown_link_returns_404(client):
    assert client.get("/api/v1/links/Zzzzzzzz").status_code == 404


# ---------- GET /{code} preview page ----------

def test_preview_page_shows_destination_without_redirecting(client):
    code = create_active(client, url="https://www.taltech.ee/oppimine")["short_code"]
    response = client.get(f"/{code}", follow_redirects=False)
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "www.taltech.ee" in response.text
    assert "https://www.taltech.ee/oppimine" in response.text
    assert f'href="/{code}/go"' in response.text


def test_preview_page_has_security_headers(client):
    code = create_active(client)["short_code"]
    headers = client.get(f"/{code}").headers
    assert "default-src 'none'" in headers["content-security-policy"]
    assert headers["x-frame-options"] == "DENY"
    assert headers["cache-control"] == "no-store"


def test_preview_page_escapes_html_in_url(client):
    code = create_active(client, url='https://example.com/?q="><script>alert(1)</script>')["short_code"]
    page = client.get(f"/{code}").text
    assert "<script>" not in page
    assert "&lt;script&gt;" in page


def test_unknown_and_malformed_codes_show_not_found_page(client):
    assert client.get("/Zzzzzzzz").status_code == 404
    assert client.get("/favicon.ico").status_code == 404
    assert client.get("/abc").status_code == 404


# ---------- GET /{code}/go redirect ----------

def test_go_redirects_to_the_same_destination_as_preview(client):
    code = create_active(client, url="https://www.taltech.ee/oppimine")["short_code"]
    response = client.get(f"/{code}/go", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["location"] == "https://www.taltech.ee/oppimine"
    assert response.headers["cache-control"] == "no-store"


def test_expired_link_is_not_redirected(client, db):
    code = create_active(client)["short_code"]
    link = db.scalar(select(Link).where(Link.short_code == code))
    link.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db.commit()

    assert client.get(f"/{code}").status_code == 410
    assert client.get(f"/{code}/go", follow_redirects=False).status_code == 410
    assert client.get(f"/api/v1/links/{code}").status_code == 410


def test_disabled_link_is_not_redirected(client, db):
    code = create_active(client)["short_code"]
    link = db.scalar(select(Link).where(Link.short_code == code))
    link.is_active = False
    db.commit()

    response = client.get(f"/{code}/go", follow_redirects=False)
    assert response.status_code == 410
    assert "disabled" in response.text


# ---------- routes that must not be shadowed by /{code} ----------

def test_docs_and_health_still_work(client):
    assert client.get("/docs").status_code == 200
    assert client.get("/api/v1/health").json() == {"status": "healthy"}

"""End-to-end test of the API with the real Smart-ID DEMO environment.

Run with: pytest -m live   (needs internet access and a test database)
"""
import pytest

from backend.app.integrations.electronic_signature import get_signature_provider
from backend.app.main import app

pytestmark = pytest.mark.live


def test_create_sign_and_open_link_with_smart_id_demo(client):
    # use the real Smart-ID provider instead of the simulated one
    app.dependency_overrides[get_signature_provider] = get_signature_provider

    response = client.post("/api/v1/links", json={
        "url": "https://www.taltech.ee/",
        "signer": {"country": "EE", "personal_code": "40504040001"},  # SK test account, answers OK
    })
    assert response.status_code == 202, response.text
    code = response.json()["short_code"]

    status = client.get(f"/api/v1/links/{code}/signing-status", params={"wait": 20}).json()
    assert status["status"] == "active", status
    assert status["link"]["signer"] == {"name": "OK TEST", "country": "EE"}
    assert client.get(f"/{code}").status_code == 200

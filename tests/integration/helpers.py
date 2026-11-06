SIGNER = {"country": "EE", "personal_code": "48010010000"}


def create(client, url="https://www.taltech.ee/", **extra):
    """POST /api/v1/links with a signer; returns the HTTP response."""
    return client.post("/api/v1/links", json={"url": url, "signer": SIGNER, **extra})


def create_active(client, url="https://www.taltech.ee/", **extra) -> dict:
    """Create a link, let the (simulated) signer sign it and return the active link data."""
    response = create(client, url, **extra)
    assert response.status_code == 202, response.text
    code = response.json()["short_code"]
    status = client.get(f"/api/v1/links/{code}/signing-status").json()
    assert status["status"] == "active", status
    return status["link"]

from fastapi.testclient import TestClient

from ui.app import ALLOWED_HOST_HEADERS, KIOSK_TOKEN, app, session


def setup_function():
    session.reset()


def test_api_rejects_missing_token():
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    response = client.get("/api/status")
    assert response.status_code == 401
    opened = client.post("/api/open")
    assert opened.status_code == 401


def test_api_rejects_wrong_token():
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    response = client.get("/api/status", headers={"Authorization": "Bearer not-the-token"})
    assert response.status_code == 401


def test_api_accepts_boot_token():
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    response = client.get("/api/status", headers={"Authorization": f"Bearer {KIOSK_TOKEN}"})
    assert response.status_code == 200


def test_host_header_allow_list():
    assert ALLOWED_HOST_HEADERS == {"127.0.0.1:8080", "localhost:8080"}
    good = TestClient(app, base_url="http://localhost:8080")
    ok = good.get("/", headers={"Authorization": f"Bearer {KIOSK_TOKEN}"})
    assert ok.status_code == 200

    bad = TestClient(app, base_url="http://evil.example:8080")
    denied = bad.get("/")
    assert denied.status_code == 403

    rebound = TestClient(app, base_url="http://127.0.0.1:8080")
    rejected = rebound.get("/api/status", headers={"Host": "attacker.test", "Authorization": f"Bearer {KIOSK_TOKEN}"})
    assert rejected.status_code == 403


def test_cors_preflight_is_disabled():
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    response = client.options("/api/open", headers={"Authorization": f"Bearer {KIOSK_TOKEN}"})
    assert response.status_code == 405
    assert "access-control-allow-origin" not in {key.lower() for key in response.headers.keys()}


def test_index_injects_token_without_text_input():
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    home = client.get("/")
    assert home.status_code == 200
    assert KIOSK_TOKEN in home.text
    assert 'id="open-worker-1"' in home.text
    assert "criminal prosecution" in home.text


def test_cross_site_fetch_and_foreign_origin_are_rejected():
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    cross_page = client.get("/", headers={"Sec-Fetch-Site": "cross-site"})
    assert cross_page.status_code == 403

    cross_api = client.get(
        "/api/status",
        headers={
            "Authorization": f"Bearer {KIOSK_TOKEN}",
            "Sec-Fetch-Site": "cross-site",
        },
    )
    assert cross_api.status_code == 403

    same_origin = client.get(
        "/api/status",
        headers={
            "Authorization": f"Bearer {KIOSK_TOKEN}",
            "Sec-Fetch-Site": "same-origin",
            "Origin": "http://127.0.0.1:8080",
        },
    )
    assert same_origin.status_code == 200

    foreign_origin = client.get(
        "/api/status",
        headers={
            "Authorization": f"Bearer {KIOSK_TOKEN}",
            "Origin": "http://evil.example",
        },
    )
    assert foreign_origin.status_code == 403

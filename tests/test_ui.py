from fastapi.testclient import TestClient

from ui.app import KIOSK_TOKEN, app, session


def setup_function():
    session.reset()


def _client() -> TestClient:
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    client.headers.update({"Authorization": f"Bearer {KIOSK_TOKEN}"})
    return client


def test_index_and_static_assets_are_offline():
    client = _client()
    home = client.get("/")
    assert home.status_code == 200
    assert "Precinct Tabulator" in home.text
    assert "cdn." not in home.text
    assert "https://" not in home.text
    assert "Demo scan" not in home.text
    assert "Scan paper ballot" in home.text
    assert 'id="export-btn"' in home.text
    assert "hidden" in home.text
    assert 'data-theme="light"' in home.text
    assert "Light / Dark" in home.text
    assert 'id="text-smaller"' in home.text
    assert 'id="text-larger"' in home.text
    assert "A-" in home.text
    assert "A+" in home.text
    assert 'data-text-size="normal"' in home.text
    assert 'id="election-meta"' in home.text
    assert 'id="fingerprint-pill"' in home.text
    assert 'id="recovery-pill"' in home.text
    assert 'id="accept-status"' in home.text
    assert 'id="usb-alert"' in home.text
    assert "Unauthorized USB drive blocked" in home.text
    assert "Tell the presiding judge" in home.text
    assert "I removed the USB drive and told the presiding judge" in home.text
    assert KIOSK_TOKEN in home.text
    assert "{{RBO_KIOSK_TOKEN}}" not in home.text
    assert 'id="open-worker-1"' in home.text
    assert 'id="close-worker-1"' in home.text
    assert 'id="clock-confirm-btn"' in home.text
    assert "Please read this before you type your name" in home.text
    assert "sealed into this machine" in home.text
    assert "criminal prosecution" in home.text
    assert 'id="osk"' not in home.text
    assert "keyboard-toggle" not in home.text
    assert "On-screen keyboard" not in home.text
    css = client.get("/static/app.css")
    js = client.get("/static/app.js")
    assert css.status_code == 200
    assert js.status_code == 200
    assert "[hidden]" in css.text
    assert "--bg: #f5f7fa;" in css.text
    assert "--panel: #ffffff;" in css.text
    assert "--ink: #0f172a;" in css.text
    assert "rbo-kiosk-theme" in js.text
    assert "rbo-kiosk-text-size" in js.text
    assert "font-size: 22px;" in css.text
    assert ".vote-count" in css.text
    assert "touch-action: manipulation" in css.text
    assert "user-select: none" in css.text
    assert "min-height: 56px" in css.text
    assert "contextmenu" in js.text
    assert "insertIntoTarget" not in js.text
    assert "keyboard-toggle" not in js.text
    assert "http://" not in css.text
    assert "https://" not in js.text
    assert "demo" not in js.text.lower()
    assert "Authorization" in js.text
    assert "fingerprint-pill" in js.text
    assert "Saved records:" in js.text
    assert "/api/usb-alert/ack" in js.text
    assert "usb-alert" in js.text
    assert "ACCEPTED" in js.text
    assert "innerHTML" not in js.text
    assert "textContent" in js.text
    assert "createElement" in js.text


def test_status_reports_integrity_and_airgap():
    client = _client()
    response = client.get("/api/status")
    assert response.status_code == 200
    payload = response.json()
    assert payload["version"] == "0.1.6"
    assert payload["integrity"]["algorithm"] == "SHA3-256"
    assert len(payload["integrity"]["root_sha3_256"]) == 64
    assert "interfaces" in payload["airgap"]
    assert payload["session"]["state"] == "closed"
    assert payload["session"]["scanner_mode"] in {"sane", "unavailable"}


def test_kiosk_open_scan_close_verify_flow(mock_sane_scanner):
    client = _client()
    confirm = client.post(
        "/api/clock/confirm",
        json={"worker_1": "Morgan Ellis", "worker_2": "Riley Chen"},
    )
    assert confirm.status_code == 200
    opened = client.post("/api/open")
    assert opened.status_code == 200
    body = opened.json()
    assert body["state"] == "open"
    fingerprint = body["public_key_fingerprint"]
    assert fingerprint
    assert fingerprint in body["zero_tape"]

    status = client.get("/api/status").json()
    assert status["session"]["public_key_fingerprint"] == fingerprint

    scan = client.post("/api/scan")
    assert scan.status_code == 200
    scan_body = scan.json()
    assert scan_body["ballot_id"] == "B-0001"
    assert scan_body["accept_message"] == "ACCEPTED"
    assert len(scan_body["cvr_hash"]) == 64
    assert "cvr_prev_hash" not in scan_body
    overlay = client.get(scan_body["image_url"])
    assert overlay.status_code == 200
    assert overlay.headers["content-type"] == "image/png"

    tally = client.get("/api/tally")
    assert tally.status_code == 200
    assert tally.json()["tally"]["ballots_cast"] == 1

    tape = client.get("/api/tape")
    assert "ZERO TAPE" in tape.json()["zero_tape"]
    assert fingerprint in tape.json()["zero_tape"]

    closed = client.post("/api/close", json={"worker_1": "Sam Patel", "worker_2": "Casey Nguyen"})
    assert closed.status_code == 200
    assert closed.json()["has_bundle"] is True
    assert fingerprint in closed.json()["closing_tape"]

    export = client.get("/api/export")
    assert export.status_code == 200

    verify = client.post("/api/verify", json={})
    assert verify.status_code == 200
    assert verify.json()["ok"] is True


def test_scan_before_open_is_rejected():
    client = _client()
    response = client.post("/api/scan")
    assert response.status_code == 409


def test_scan_without_hardware_returns_error():
    client = _client()
    confirm = client.post(
        "/api/clock/confirm",
        json={"worker_1": "Morgan Ellis", "worker_2": "Riley Chen"},
    )
    assert confirm.status_code == 200
    opened = client.post("/api/open")
    assert opened.status_code == 200
    response = client.post("/api/scan")
    assert response.status_code == 503
    assert "SANE" in response.json()["detail"] or "scanimage" in response.json()["detail"]

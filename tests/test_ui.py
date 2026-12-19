from fastapi.testclient import TestClient

from ui.app import app, session


client = TestClient(app)


def setup_function():
    session.reset()


def test_index_and_static_assets_are_offline():
    home = client.get("/")
    assert home.status_code == 200
    assert "Precinct Tabulator" in home.text
    assert "cdn." not in home.text
    assert "https://" not in home.text
    assert "Demo scan" not in home.text
    assert "Scan paper ballot" in home.text
    assert 'id="export-link"' in home.text
    assert "hidden" in home.text
    assert 'data-theme="light"' in home.text
    assert "Light / Dark" in home.text
    assert 'id="text-smaller"' in home.text
    assert 'id="text-larger"' in home.text
    assert "A-" in home.text
    assert "A+" in home.text
    assert 'data-text-size="normal"' in home.text
    assert 'id="election-meta"' in home.text
    assert "<input" not in home.text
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


def test_status_reports_integrity_and_airgap():
    response = client.get("/api/status")
    assert response.status_code == 200
    payload = response.json()
    assert payload["integrity"]["algorithm"] == "SHA3-256"
    assert len(payload["integrity"]["root_sha3_256"]) == 64
    assert "interfaces" in payload["airgap"]
    assert payload["session"]["state"] == "closed"
    assert payload["session"]["scanner_mode"] in {"sane", "unavailable"}


def test_kiosk_open_scan_close_verify_flow(mock_sane_scanner):
    opened = client.post("/api/open")
    assert opened.status_code == 200
    assert opened.json()["state"] == "open"

    scan = client.post("/api/scan")
    assert scan.status_code == 200
    body = scan.json()
    assert body["ballot_id"] == "B-0001"
    assert len(body["cvr_hash"]) == 64
    overlay = client.get(body["image_url"])
    assert overlay.status_code == 200
    assert overlay.headers["content-type"] == "image/png"

    tally = client.get("/api/tally")
    assert tally.status_code == 200
    assert tally.json()["tally"]["ballots_cast"] == 1

    tape = client.get("/api/tape")
    assert "ZERO TAPE" in tape.json()["zero_tape"]

    closed = client.post("/api/close")
    assert closed.status_code == 200
    assert closed.json()["has_bundle"] is True

    export = client.get("/api/export")
    assert export.status_code == 200

    verify = client.post("/api/verify", json={})
    assert verify.status_code == 200
    assert verify.json()["ok"] is True


def test_scan_before_open_is_rejected():
    response = client.post("/api/scan")
    assert response.status_code == 409


def test_scan_without_hardware_returns_error():
    opened = client.post("/api/open")
    assert opened.status_code == 200
    response = client.post("/api/scan")
    assert response.status_code == 503
    assert "SANE" in response.json()["detail"] or "scanimage" in response.json()["detail"]

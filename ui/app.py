"""Air-gapped kiosk tabulator. Binds to 127.0.0.1 only."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from tabulator.os_verify import is_live_booted_iso, read_os_verification_status
from tabulator.scanner import ScannerError
from tabulator.session import PrecinctSession, SessionError, StorageError
from tabulator.usb_guard import UsbGuard

ROOT = Path(__file__).resolve().parents[1]
STATIC = Path(__file__).resolve().parent / "static"
WORK = ROOT / "var" / "session"

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}
ALLOWED_HOST_HEADERS = {"127.0.0.1:8080", "localhost:8080"}
ALLOWED_ORIGINS = {"http://127.0.0.1:8080", "http://localhost:8080"}
KIOSK_TOKEN = secrets.token_urlsafe(32)
KIOSK_VERSION = "0.1.5"

app = FastAPI(
    title="Republic Ballot OS Kiosk",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
session = PrecinctSession(work_dir=WORK)
usb_guard = UsbGuard()


class VerifyRequest(BaseModel):
    bundle: dict[str, Any] | None = None


class UsbAlertAckRequest(BaseModel):
    event_id: str | None = None


class ClockConfirmRequest(BaseModel):
    worker_1: str
    worker_2: str
    acknowledge_anomaly: bool = False


class ClockAdjustRequest(BaseModel):
    year: int
    month: int
    day: int
    hour: int
    minute: int


class CloseRequest(BaseModel):
    worker_1: str
    worker_2: str


def ingest_usb_events() -> None:
    """Pull USB watcher events into the open precinct audit log."""
    usb_guard.poll()
    if session.state != "open":
        return
    pending = usb_guard.pending_session_records()
    ingested = []
    for record in pending:
        if session.record_usb_event(record) is not None:
            ingested.append(record)
    usb_guard.mark_session_ingested(ingested)


@app.middleware("http")
async def harden_localhost(request: Request, call_next):
    host_header = request.headers.get("host", "")
    if host_header not in ALLOWED_HOST_HEADERS:
        return JSONResponse({"error": "invalid Host header"}, status_code=403)

    client_host = request.client.host if request.client else ""
    if client_host not in LOOPBACK_HOSTS:
        return JSONResponse({"error": "kiosk accepts localhost connections only"}, status_code=403)

    if request.method == "OPTIONS":
        return JSONResponse({"error": "CORS is disabled"}, status_code=405)

    origin = request.headers.get("origin", "").strip()
    if origin and origin not in ALLOWED_ORIGINS:
        return JSONResponse({"error": "invalid Origin header"}, status_code=403)

    fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    if request.url.path.startswith("/api/"):
        # Browser calls from the kiosk page send same-origin. Non-browser
        # clients such as pytest omit the header; a forged header is still
        # not a local-process authentication boundary.
        if fetch_site and fetch_site != "same-origin":
            return JSONResponse({"error": "cross-site API requests are rejected"}, status_code=403)
        if not _token_ok(request):
            return JSONResponse({"error": "kiosk token required"}, status_code=401)
    elif fetch_site == "cross-site":
        return JSONResponse({"error": "cross-site kiosk page requests are rejected"}, status_code=403)

    response = await call_next(request)
    if "access-control-allow-origin" in response.headers:
        del response.headers["access-control-allow-origin"]
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Cache-Control"] = "no-store"
    return response


def _token_ok(request: Request) -> bool:
    authorization = request.headers.get("authorization", "")
    header_token = request.headers.get("x-rbo-kiosk-token", "")
    expected = f"Bearer {KIOSK_TOKEN}"
    if authorization and hmac.compare_digest(authorization, expected):
        return True
    if header_token and hmac.compare_digest(header_token, KIOSK_TOKEN):
        return True
    return False


@app.get("/")
def index() -> HTMLResponse:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    html = html.replace("{{RBO_KIOSK_TOKEN}}", KIOSK_TOKEN)
    return HTMLResponse(html)


@app.get("/api/status")
def api_status() -> dict[str, Any]:
    ingest_usb_events()
    return {
        "product": "Republic Ballot OS",
        "version": KIOSK_VERSION,
        "integrity": integrity_report(),
        "os_verification": read_os_verification_status(
            session.os_verification_path,
            require_verified=is_live_booted_iso(),
        ),
        "airgap": airgap_report(),
        "session": session.snapshot(),
        "usb_alert": usb_guard.active_alert() if usb_guard.enabled else None,
        "usb_guard": usb_guard.status(),
    }


@app.post("/api/clock/confirm")
def api_clock_confirm(body: ClockConfirmRequest) -> dict[str, Any]:
    try:
        return session.confirm_opening_clock(
            body.worker_1,
            body.worker_2,
            acknowledge_anomaly=body.acknowledge_anomaly,
        )
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except StorageError as exc:
        raise HTTPException(status_code=507, detail=str(exc)) from exc


@app.post("/api/clock/override")
def api_clock_override(body: ClockConfirmRequest) -> dict[str, Any]:
    try:
        return session.acknowledge_clock_override(body.worker_1, body.worker_2)
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except StorageError as exc:
        raise HTTPException(status_code=507, detail=str(exc)) from exc


@app.post("/api/clock/adjust")
def api_clock_adjust(body: ClockAdjustRequest) -> dict[str, Any]:
    try:
        return session.adjust_clock(
            year=body.year,
            month=body.month,
            day=body.day,
            hour=body.hour,
            minute=body.minute,
        )
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/open")
def api_open() -> dict[str, Any]:
    try:
        session.open_precinct()
        ingest_usb_events()
        return session.snapshot()
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except StorageError as exc:
        raise HTTPException(status_code=507, detail=str(exc)) from exc


@app.post("/api/usb-alert/ack")
def api_usb_alert_ack(body: UsbAlertAckRequest) -> dict[str, Any]:
    ingest_usb_events()
    alert = usb_guard.active_alert()
    event_id = (body.event_id or (alert or {}).get("event_id") or "").strip()
    if not event_id:
        raise HTTPException(status_code=409, detail="no unauthorized USB alert is waiting")
    try:
        record = usb_guard.dismiss(event_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="unknown USB alert") from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ingest_usb_events()
    return {
        "ok": True,
        "dismissed": record,
        "usb_alert": usb_guard.active_alert() if usb_guard.enabled else None,
        "usb_guard": usb_guard.status(),
        "session": session.snapshot(),
    }


@app.post("/api/reprint")
async def api_reprint(request: Request) -> dict[str, Any]:
    which = "zero"
    try:
        body = await request.json()
        if isinstance(body, dict) and body.get("tape") == "closing":
            which = "closing"
    except Exception:
        which = "zero"
    try:
        return session.reprint_tape(which)
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/scan")
def api_scan() -> dict[str, Any]:
    ingest_usb_events()
    try:
        ballot = session.scan_ballot()
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ScannerError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except StorageError as exc:
        raise HTTPException(status_code=507, detail=str(exc)) from exc
    return {
        "ballot_id": ballot["ballot_id"],
        "image_url": f"/api/ballots/{ballot['ballot_id']}/overlay",
        "raw_image_url": f"/api/ballots/{ballot['ballot_id']}/image",
        "image_sha3_256": ballot["image_sha3_256"],
        "cvr_hash": ballot["cvr"]["hash"],
        "interpretation": ballot["interpretation"],
        "audit_line": ballot["audit_line"],
        "durable": ballot["durable"],
        "accept_message": ballot["accept_message"],
        "session": session.snapshot(),
    }


@app.get("/api/tally")
def api_tally() -> dict[str, Any]:
    return {"tally": session.tally(), "session": session.snapshot()}


@app.get("/api/tape")
def api_tape() -> dict[str, Any]:
    return {
        "zero_tape": session.zero_tape,
        "closing_tape": session.closing_tape,
        "batch_audit": [ballot["audit_line"] for ballot in session.ballots],
    }


@app.post("/api/close")
def api_close(body: CloseRequest) -> dict[str, Any]:
    ingest_usb_events()
    try:
        return session.close_precinct(body.worker_1, body.worker_2)
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except StorageError as exc:
        raise HTTPException(status_code=507, detail=str(exc)) from exc


@app.get("/api/export")
def api_export() -> FileResponse:
    try:
        session.export_bundle()
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    path = session.work_dir / "precinct_bundle.json"
    return FileResponse(path, filename="precinct_bundle.json", media_type="application/json")


@app.post("/api/verify")
def api_verify(body: VerifyRequest) -> dict[str, Any]:
    try:
        return session.verify_exported_bundle(body.bundle)
    except SessionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/ballots/{ballot_id}/image")
def api_ballot_image(ballot_id: str) -> FileResponse:
    return _ballot_file(ballot_id, overlay=False)


@app.get("/api/ballots/{ballot_id}/overlay")
def api_ballot_overlay(ballot_id: str) -> FileResponse:
    return _ballot_file(ballot_id, overlay=True)


def _ballot_file(ballot_id: str, *, overlay: bool) -> FileResponse:
    if not ballot_id.startswith("B-") or not ballot_id[2:].isdigit():
        raise HTTPException(status_code=400, detail="invalid ballot id")
    suffix = "-overlay.png" if overlay else ".png"
    path = session.work_dir / f"{ballot_id}{suffix}"
    if not path.exists():
        raise HTTPException(status_code=404, detail="ballot image not found")
    return FileResponse(path, media_type="image/png")


_INTEGRITY_CACHE_TTL = 60.0
_integrity_cache_at: float = 0.0
_integrity_cache_val: dict[str, Any] | None = None


def integrity_report(*, force: bool = False) -> dict[str, Any]:
    global _integrity_cache_at, _integrity_cache_val
    now = time.monotonic()
    if (
        not force
        and _integrity_cache_val is not None
        and (now - _integrity_cache_at) < _INTEGRITY_CACHE_TTL
    ):
        return _integrity_cache_val
    files = sorted(
        [
            *ROOT.joinpath("crypto").glob("*.py"),
            *ROOT.joinpath("tabulator").glob("*.py"),
            *ROOT.joinpath("ui").glob("*.py"),
            *STATIC.glob("*"),
            ROOT / "demo" / "sample_election.json",
        ]
    )
    digest = hashlib.sha3_256()
    listed = []
    for path in files:
        if not path.is_file():
            continue
        data = path.read_bytes()
        file_hash = hashlib.sha3_256(data).hexdigest()
        digest.update(path.relative_to(ROOT).as_posix().encode("utf-8"))
        digest.update(data)
        listed.append({"path": path.relative_to(ROOT).as_posix(), "sha3_256": file_hash})
    report = {
        "ok": True,
        "algorithm": "SHA3-256",
        "root_sha3_256": digest.hexdigest(),
        "files": listed,
    }
    _integrity_cache_at = now
    _integrity_cache_val = report
    return report


def airgap_report() -> dict[str, Any]:
    net_dir = Path("/sys/class/net")
    interfaces = []
    if net_dir.exists():
        for entry in sorted(net_dir.iterdir()):
            name = entry.name
            operstate = (entry / "operstate").read_text(encoding="utf-8").strip() if (entry / "operstate").exists() else "unknown"
            interfaces.append({"name": name, "operstate": operstate, "loopback": name == "lo"})
    non_loopback_up = [
        item["name"]
        for item in interfaces
        if not item["loopback"] and item["operstate"] in {"up", "unknown"}
    ]
    return {
        "ok": len(non_loopback_up) == 0,
        "interfaces": interfaces,
        "non_loopback_active": non_loopback_up,
        "detail": (
            "only loopback is active"
            if not non_loopback_up
            else "non-loopback interfaces are present; confirm the live OS blacklist before election use"
        ),
    }


def main() -> None:
    import uvicorn

    uvicorn.run("ui.app:app", host="127.0.0.1", port=8080, reload=False)


if __name__ == "__main__":
    main()

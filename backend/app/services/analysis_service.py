import hashlib
import os
import re
import secrets
import tempfile
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.models import Alert, Analysis, User
from app.network.analyzer import analyze
from app.network.pcap_parser import ALLOWED_EXTENSIONS, InvalidCapture, ParseResult, parse_pcap
from app.network.records import PacketRecord

_slots = threading.BoundedSemaphore(max(1, get_settings().max_concurrent_analyses))

SOURCE_LABELS = {
    "pcap": "Uploaded PCAP analysis (real captured traffic)",
    "live": "Live capture (passive, authorised interface)",
    "simulated": "SIMULATED traffic (synthetic, not real network activity)",
}


@contextmanager
def analysis_slot():
    if not _slots.acquire(blocking=False):
        raise HTTPException(429, "The server is busy with other analyses. Try again in a moment.")
    try:
        yield
    finally:
        _slots.release()


def sanitize_filename(name: str | None) -> str:
    base = os.path.basename((name or "capture").replace("\\", "/"))
    base = re.sub(r"[^A-Za-z0-9._ -]", "_", base).strip(" .")[:120]
    return base or "capture"


def save_upload(upload: UploadFile) -> tuple[Path, str, str, int]:
    """Stream the upload to a private temp file with a hard size cap. Returns (path, safe_name, sha256, size)."""
    s = get_settings()
    name = sanitize_filename(upload.filename)
    if not name.lower().endswith(ALLOWED_EXTENSIONS):
        raise HTTPException(415, "Only .pcap, .pcapng and .cap files are accepted.")
    limit = s.max_upload_mb * 1024 * 1024
    fd, tmp = tempfile.mkstemp(prefix="netsentry_", suffix=".capture")
    h, size = hashlib.sha256(), 0
    try:
        with os.fdopen(fd, "wb") as f:
            while chunk := upload.file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"File is larger than the {s.max_upload_mb} MB limit.")
                h.update(chunk)
                f.write(chunk)
        if size == 0:
            raise HTTPException(422, "The uploaded file is empty.")
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return Path(tmp), name, h.hexdigest(), size


def parse_saved(path: Path) -> ParseResult:
    s = get_settings()
    try:
        return parse_pcap(path, s.max_packets, s.analysis_timeout_seconds)
    except InvalidCapture as e:
        raise HTTPException(422, str(e))
    finally:
        path.unlink(missing_ok=True)  # uploaded data is never kept or executed


def _to_dt(ts: float) -> datetime:
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return datetime.now(timezone.utc).replace(tzinfo=None)


def persist_analysis(db: Session, user: User, title: str, source_type: str, records: list[PacketRecord],
                     sha256: str | None = None, size: int = 0, capture: dict | None = None) -> Analysis:
    res = analyze(records)
    res.summary["capture"] = capture or {}
    res.summary["source_label"] = SOURCE_LABELS[source_type]
    a = Analysis(
        user_id=user.id, title=title[:255], source_type=source_type, sha256=sha256, file_size=size,
        total_packets=res.records_count, total_bytes=res.total_bytes, duration=round(res.end_ts - res.start_ts, 3),
        normal_packets=res.normal, suspicious_packets=res.suspicious, attack_packets=res.attack,
        alert_count=len(res.detections), summary=res.summary, engine=res.engine)
    db.add(a)
    db.flush()
    for d in res.detections:
        db.add(Alert(
            event_id="EVT-" + secrets.token_hex(5).upper(), analysis_id=a.id, user_id=user.id, timestamp=_to_dt(d.timestamp),
            src_ip=d.src[:64], dst_ip=d.dst[:64], protocol=d.protocol[:16], category=d.category, severity=d.severity, reason=d.reason,
            status="New", detection_method="ml" if d.rule_id == "ml_flow_classifier" else "rule", rule_id=d.rule_id,
            source_type=source_type, evidence=d.evidence))
    db.commit()
    db.refresh(a)
    return a

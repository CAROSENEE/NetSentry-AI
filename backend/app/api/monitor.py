from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import get_current_user, log_system, require_admin
from app.core.rate_limit import rate_limit
from app.database.session import get_db
from app.models.models import User
from app.network import live, simulator
from app.schemas.schemas import AnalysisOut, LiveCaptureIn
from app.services.analysis_service import analysis_slot, persist_analysis
from sqlalchemy.orm import Session

router = APIRouter(prefix="/api/monitor", tags=["monitor"])


@router.get("/status")
def status(_: User = Depends(get_current_user)):
    return {"live": live.capability(), "scenarios": list(simulator.SCENARIOS)}


@router.post("/capture", response_model=AnalysisOut, status_code=201, dependencies=[Depends(rate_limit("capture", 5, 600))])
def capture(body: LiveCaptureIn, user: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Passive capture on an authorised interface (admin only, opt-in via server configuration)."""
    if not body.authorized:
        raise HTTPException(400, "You must confirm you are authorised to monitor this network.")
    with analysis_slot():
        try:
            records = live.capture(body.interface, body.duration_seconds, body.max_packets)
        except live.LiveCaptureError as e:
            log_system(db, user, "live_capture_refused", str(e)[:200], "warning")
            raise HTTPException(400, str(e))
        a = persist_analysis(db, user, f"Live capture on {body.interface}", "live", records,
                             capture={"interface": body.interface, "requested_seconds": body.duration_seconds, "passive": True})
    log_system(db, user, "live_capture", f"{body.interface}: {a.total_packets} packets, {a.alert_count} alerts")
    return a

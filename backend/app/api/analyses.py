from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, log_system, require_writer
from app.core.rate_limit import rate_limit
from app.database.session import get_db
from app.models.models import Alert, Analysis, User
from app.network import simulator
from app.schemas.schemas import AnalysisListItem, AnalysisOut, SimulateIn
from app.services.analysis_service import analysis_slot, parse_saved, persist_analysis, save_upload
from app.services.report import build_analysis_report

router = APIRouter(prefix="/api/analyses", tags=["analyses"])


def get_analysis(db: Session, user: User, analysis_id: int) -> Analysis:
    a = db.get(Analysis, analysis_id)
    if not a or (a.user_id != user.id and not user.is_admin):
        raise HTTPException(404, "Analysis not found.")
    return a


@router.post("/pcap", response_model=AnalysisOut, status_code=201, dependencies=[Depends(rate_limit("upload", 20, 600))])
def upload_pcap(file: UploadFile = File(...), user: User = Depends(require_writer), db: Session = Depends(get_db)):
    """Upload a PCAP/PCAPNG. The file is validated, parsed as data only, analysed and deleted."""
    with analysis_slot():
        path, name, sha, size = save_upload(file)
        parsed = parse_saved(path)
        capture = {"format": parsed.file_format, "packets_read": parsed.packets_read, "packets_skipped": parsed.skipped,
                   "truncated": parsed.truncated, "truncated_reason": parsed.truncated_reason}
        a = persist_analysis(db, user, name, "pcap", parsed.records, sha, size, capture)
    log_system(db, user, "pcap_analysis", f"{name} - {a.total_packets} packets, {a.alert_count} alerts")
    return a


@router.post("/simulate", response_model=AnalysisOut, status_code=201, dependencies=[Depends(rate_limit("simulate", 30, 600))])
def simulate(data: SimulateIn, user: User = Depends(require_writer), db: Session = Depends(get_db)):
    """Generate SYNTHETIC traffic and run it through the real detection pipeline. Always labelled 'simulated'."""
    with analysis_slot():
        a = persist_analysis(db, user, f"Simulated: {data.scenario.replace('_', ' ')}", "simulated", simulator.generate(data.scenario),
                             capture={"note": "Synthetic traffic generated in memory. No packets were sent."})
    log_system(db, user, "simulation", f"Scenario {data.scenario}")
    return a


@router.get("", response_model=list[AnalysisListItem])
def list_analyses(source_type: str | None = Query(None, pattern="^(pcap|live|simulated)$"), skip: int = Query(0, ge=0),
                  limit: int = Query(50, ge=1, le=200), user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q = select(Analysis).where(Analysis.user_id == user.id)
    if source_type:
        q = q.where(Analysis.source_type == source_type)
    return db.scalars(q.order_by(Analysis.created_at.desc(), Analysis.id.desc()).offset(skip).limit(limit)).all()


@router.get("/{analysis_id}", response_model=AnalysisOut)
def get_one(analysis_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return get_analysis(db, user, analysis_id)


@router.delete("/{analysis_id}", status_code=204)
def delete(analysis_id: int, user: User = Depends(require_writer), db: Session = Depends(get_db)):
    a = get_analysis(db, user, analysis_id)
    db.delete(a)
    db.commit()
    log_system(db, user, "analysis_deleted", f"Analysis #{analysis_id}")
    return Response(status_code=204)


@router.get("/{analysis_id}/report")
def report(analysis_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    a = get_analysis(db, user, analysis_id)
    alerts = db.scalars(select(Alert).where(Alert.analysis_id == a.id).order_by(Alert.timestamp)).all()
    sev = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    alerts.sort(key=lambda x: sev.get(x.severity, 9))
    return Response(build_analysis_report(a, alerts), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="netsentry-report-{a.id}.pdf"'})

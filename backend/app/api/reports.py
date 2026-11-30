from fastapi import APIRouter, Depends, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dashboard import SEVS, user_overview
from app.api.deps import get_current_user
from app.database.session import get_db
from app.models.models import Analysis, User
from app.services.report import build_summary_report

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/summary")
def summary_report(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    ov = user_overview(db, user.id)
    totals = {"Analyses": ov["analyses"], "Packets analysed": ov["total_packets"], "Total alerts": ov["total_alerts"],
              "Attack-category alerts": ov["detected_attacks"], "Packets not flagged": ov["normal_packets"],
              "Packets in suspicious flows": ov["suspicious_packets"], "Packets in attack flows": ov["attack_packets"]}
    analyses = db.scalars(select(Analysis).where(Analysis.user_id == user.id).order_by(Analysis.created_at.desc()).limit(30)).all()
    pdf = build_summary_report(user.username, totals, {s: ov["by_severity"].get(s, 0) for s in SEVS}, ov["by_category"], analyses)
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": 'attachment; filename="netsentry-summary.pdf"'})

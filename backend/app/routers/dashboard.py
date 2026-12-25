
from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import get_current_user
from app.models.asset import Asset
from app.models.vulnerability import Vulnerability
from app.models.user import User

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get("")
def get_dashboard(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    total_assets = db.scalar(
        select(func.count()).select_from(Asset)
    ) or 0

    total_vulnerabilities = db.scalar(
        select(func.count()).select_from(Vulnerability)
    ) or 0

    critical_vulnerabilities = db.scalar(
        select(func.count()).select_from(Vulnerability)
        .where(Vulnerability.severity == "critical")
    ) or 0

    high_vulnerabilities = db.scalar(
        select(func.count()).select_from(Vulnerability)
        .where(Vulnerability.severity == "high")
    ) or 0

    open_vulnerabilities = db.scalar(
        select(func.count()).select_from(Vulnerability)
        .where(Vulnerability.status == "open")
    ) or 0

    resolved_vulnerabilities = db.scalar(
        select(func.count()).select_from(Vulnerability)
        .where(Vulnerability.status == "resolved")
    ) or 0

    return {
        "total_assets": total_assets,
        "total_vulnerabilities": total_vulnerabilities,
        "critical_vulnerabilities": critical_vulnerabilities,
        "high_vulnerabilities": high_vulnerabilities,
        "open_vulnerabilities": open_vulnerabilities,
        "resolved_vulnerabilities": resolved_vulnerabilities,
    }


from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import require_role
from app.models.asset import Asset
from app.models.audit_log import AuditLog
from app.models.user import User
from app.models.vulnerability import Vulnerability
from app.schemas.vulnerability import (
    VulnerabilityCreate,
    VulnerabilityResponse,
    VulnerabilityUpdate,
)

router = APIRouter(
    prefix="/vulnerabilities",
    tags=["Vulnerabilities"],
)

ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}
ALLOWED_STATUSES = {"open", "in_progress", "resolved", "accepted"}


@router.post("", response_model=VulnerabilityResponse, status_code=201)
def create_vulnerability(
    payload: VulnerabilityCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin", "analyst")),
):
    if payload.severity.lower() not in ALLOWED_SEVERITIES:
        raise HTTPException(status_code=422, detail="Invalid severity")

    if payload.status.lower() not in ALLOWED_STATUSES:
        raise HTTPException(status_code=422, detail="Invalid status")

    if not db.get(Asset, payload.asset_id):
        raise HTTPException(status_code=404, detail="Asset not found")

    item = Vulnerability(
        **payload.model_dump(),
        created_by=user.id,
    )

    db.add(item)
    db.flush()

    db.add(
        AuditLog(
            user_id=user.id,
            action="vulnerability.create",
            entity_type="vulnerability",
            entity_id=item.id,
            details=f"Created vulnerability: {item.title}",
        )
    )

    db.commit()
    db.refresh(item)

    return item


@router.get("", response_model=list[VulnerabilityResponse])
def list_vulnerabilities(
    db: Session = Depends(get_db),
    user: User = Depends(
        require_role("admin", "analyst", "viewer")
    ),
):
    return list(
        db.scalars(
            select(Vulnerability).order_by(
                Vulnerability.id.desc()
            )
        ).all()
    )


@router.patch(
    "/{vulnerability_id}",
    response_model=VulnerabilityResponse,
)
def update_vulnerability(
    vulnerability_id: int,
    payload: VulnerabilityUpdate,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin", "analyst")),
):
    item = db.get(Vulnerability, vulnerability_id)

    if not item:
        raise HTTPException(
            status_code=404,
            detail="Vulnerability not found",
        )

    changes = payload.model_dump(exclude_unset=True)

    if (
        "severity" in changes
        and changes["severity"].lower() not in ALLOWED_SEVERITIES
    ):
        raise HTTPException(status_code=422, detail="Invalid severity")

    if (
        "status" in changes
        and changes["status"].lower() not in ALLOWED_STATUSES
    ):
        raise HTTPException(status_code=422, detail="Invalid status")

    for key, value in changes.items():
        setattr(item, key, value)

    db.add(
        AuditLog(
            user_id=user.id,
            action="vulnerability.update",
            entity_type="vulnerability",
            entity_id=item.id,
            details=f"Updated vulnerability: {item.title}",
        )
    )

    db.commit()
    db.refresh(item)

    return item

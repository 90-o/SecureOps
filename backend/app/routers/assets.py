
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import get_current_user, require_role
from app.models.asset import Asset
from app.models.audit_log import AuditLog
from app.models.user import User
from app.schemas.asset import AssetCreate, AssetResponse

router = APIRouter(prefix="/assets", tags=["Assets"])


@router.post("", response_model=AssetResponse, status_code=201)
def create_asset(
    payload: AssetCreate,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    asset = Asset(**payload.model_dump(), created_by=user.id)

    db.add(asset)
    db.flush()

    db.add(
        AuditLog(
            user_id=user.id,
            action="asset.create",
            entity_type="asset",
            entity_id=asset.id,
            details=f"Created asset: {asset.name}",
        )
    )

    db.commit()
    db.refresh(asset)

    return asset


@router.get("", response_model=list[AssetResponse])
def list_assets(
    db: Session = Depends(get_db),
    user: User = Depends(
        require_role("admin", "analyst", "viewer")
    ),
):
    return list(
        db.scalars(
            select(Asset).order_by(Asset.id.desc())
        ).all()
    )


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(
        require_role("admin", "analyst", "viewer")
    ),
):
    asset = db.get(Asset, asset_id)

    if not asset:
        raise HTTPException(
            status_code=404,
            detail="Asset not found",
        )

    return asset


@router.delete("/{asset_id}", status_code=204)
def delete_asset(
    asset_id: int,
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
):
    asset = db.get(Asset, asset_id)

    if not asset:
        raise HTTPException(
            status_code=404,
            detail="Asset not found",
        )

    db.add(
        AuditLog(
            user_id=user.id,
            action="asset.delete",
            entity_type="asset",
            entity_id=asset.id,
            details=f"Deleted asset: {asset.name}",
        )
    )

    db.delete(asset)
    db.commit()

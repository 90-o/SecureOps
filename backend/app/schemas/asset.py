from pydantic import BaseModel, Field


class AssetCreate(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    asset_type: str = Field(min_length=1, max_length=60)
    hostname: str | None = None
    ip_address: str | None = None
    owner: str | None = None
    description: str | None = None
    status: str = "active"


class AssetResponse(AssetCreate):
    id: int

    model_config = {"from_attributes": True}

from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime


class ModuleVisibilityItem(BaseModel):
    id: str
    page_name: str
    route_path: str
    parent_module: Optional[str] = None
    submodule_name: Optional[str] = None
    is_visible_to_users: bool = True
    is_visible_to_admin: bool = True  # always True, never changes
    last_updated_at: Optional[str] = None
    updated_by: Optional[str] = None
    icon: Optional[str] = None
    description: Optional[str] = None
    sort_order: int = 0

    class Config:
        json_schema_extra = {
            "example": {
                "id": "secure-configuration",
                "page_name": "Secure Configuration",
                "route_path": "/secure-configuration",
                "parent_module": None,
                "submodule_name": None,
                "is_visible_to_users": True,
                "is_visible_to_admin": True,
                "last_updated_at": "2026-06-13T10:00:00Z",
                "updated_by": "admin@example.com",
                "icon": "Shield",
                "description": "CIS Benchmark audit script generation",
                "sort_order": 1
            }
        }


class VisibilityToggleRequest(BaseModel):
    module_id: str
    is_visible_to_users: bool
    updated_by: str


class VisibilityBulkUpdateRequest(BaseModel):
    updates: List[VisibilityToggleRequest]


class VisibilityRegistryResponse(BaseModel):
    items: List[ModuleVisibilityItem]
    total: int
    last_sync: str

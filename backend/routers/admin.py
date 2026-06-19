from fastapi import APIRouter, HTTPException, Header
from typing import Optional

from ..models.visibility import (
    ModuleVisibilityItem,
    VisibilityToggleRequest,
    VisibilityBulkUpdateRequest,
    VisibilityRegistryResponse,
)
from ..services.visibility_service import (
    get_all_modules,
    get_visible_modules_for_user,
    toggle_module_visibility,
    get_module_by_id,
    is_route_accessible,
)

router = APIRouter(prefix="/admin", tags=["Admin — Module Visibility"])


def _require_admin(x_user_role: Optional[str]) -> None:
    """Minimal role check — replace with your real auth middleware."""
    if x_user_role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Admin access required. This endpoint is restricted to administrators."
        )


@router.get("/visibility", response_model=VisibilityRegistryResponse)
def get_visibility_registry(x_user_role: Optional[str] = Header(None)):
    """Get the full module visibility registry. Admin only."""
    _require_admin(x_user_role)
    return get_all_modules()


@router.get("/visibility/user", response_model=VisibilityRegistryResponse)
def get_user_visible_modules(x_user_role: Optional[str] = Header(None)):
    """Get modules visible to the current user (filtered by role)."""
    is_admin = x_user_role == "admin"
    from datetime import datetime, timezone
    items = get_visible_modules_for_user(is_admin)
    return VisibilityRegistryResponse(
        items=items,
        total=len(items),
        last_sync=datetime.now(timezone.utc).isoformat()
    )


@router.patch("/visibility/toggle", response_model=ModuleVisibilityItem)
def toggle_visibility(request: VisibilityToggleRequest, x_user_role: Optional[str] = Header(None)):
    """Toggle visibility of a module for normal users. Admin only."""
    _require_admin(x_user_role)

    # Prevent hiding admin pages via the API — they are always hidden from users
    module = get_module_by_id(request.module_id)
    if not module:
        raise HTTPException(status_code=404, detail=f"Module '{request.module_id}' not found")

    # Admin panel items cannot be made visible to normal users
    if module.route_path.startswith("/admin") and request.is_visible_to_users:
        raise HTTPException(
            status_code=400,
            detail="Admin panel pages cannot be made visible to normal users."
        )

    updated = toggle_module_visibility(request)
    if not updated:
        raise HTTPException(status_code=404, detail=f"Module '{request.module_id}' not found")
    return updated


@router.patch("/visibility/bulk", response_model=VisibilityRegistryResponse)
def bulk_toggle_visibility(request: VisibilityBulkUpdateRequest, x_user_role: Optional[str] = Header(None)):
    """Bulk update visibility for multiple modules. Admin only."""
    _require_admin(x_user_role)
    for update in request.updates:
        module = get_module_by_id(update.module_id)
        if module and module.route_path.startswith("/admin") and update.is_visible_to_users:
            raise HTTPException(
                status_code=400,
                detail=f"Admin page '{update.module_id}' cannot be made visible to normal users."
            )
        toggle_module_visibility(update)
    return get_all_modules()


@router.get("/visibility/check")
def check_route_access(route: str, x_user_role: Optional[str] = Header(None)):
    """Check if a specific route is accessible for the current user role."""
    is_admin = x_user_role == "admin"
    accessible = is_route_accessible(route, is_admin)
    return {
        "route": route,
        "accessible": accessible,
        "role": x_user_role or "user"
    }

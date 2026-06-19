import json
import os
from datetime import datetime, timezone
from typing import List, Optional
from ..models.visibility import ModuleVisibilityItem, VisibilityToggleRequest, VisibilityRegistryResponse

REGISTRY_PATH = os.path.join(os.path.dirname(__file__), "../data/visibility_registry.json")


def _load_registry() -> dict:
    with open(REGISTRY_PATH, "r") as f:
        return json.load(f)


def _save_registry(data: dict) -> None:
    with open(REGISTRY_PATH, "w") as f:
        json.dump(data, f, indent=2)


def get_all_modules() -> VisibilityRegistryResponse:
    data = _load_registry()
    items = [ModuleVisibilityItem(**item) for item in data["items"]]
    return VisibilityRegistryResponse(
        items=items,
        total=len(items),
        last_sync=data.get("last_sync", datetime.now(timezone.utc).isoformat())
    )


def get_visible_modules_for_user(is_admin: bool) -> List[ModuleVisibilityItem]:
    data = _load_registry()
    items = [ModuleVisibilityItem(**item) for item in data["items"]]
    if is_admin:
        return items
    return [item for item in items if item.is_visible_to_users]


def toggle_module_visibility(request: VisibilityToggleRequest) -> Optional[ModuleVisibilityItem]:
    data = _load_registry()
    for item in data["items"]:
        if item["id"] == request.module_id:
            # Admin visibility is immutable — always True
            if item.get("id", "").startswith("admin"):
                item["is_visible_to_users"] = False  # admin pages always hidden from users
            else:
                item["is_visible_to_users"] = request.is_visible_to_users
            item["is_visible_to_admin"] = True  # never changes
            item["last_updated_at"] = datetime.now(timezone.utc).isoformat()
            item["updated_by"] = request.updated_by
            _save_registry(data)
            data["last_sync"] = datetime.now(timezone.utc).isoformat()
            _save_registry(data)
            return ModuleVisibilityItem(**item)
    return None


def get_module_by_id(module_id: str) -> Optional[ModuleVisibilityItem]:
    data = _load_registry()
    for item in data["items"]:
        if item["id"] == module_id:
            return ModuleVisibilityItem(**item)
    return None


def is_route_accessible(route_path: str, is_admin: bool) -> bool:
    """Check if a route is accessible for the given role. Admin always has access."""
    if is_admin:
        return True
    data = _load_registry()
    for item in data["items"]:
        if item["route_path"] == route_path:
            return item.get("is_visible_to_users", True)
    # If not in registry, default to visible (safe default)
    return True

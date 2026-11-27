from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse

from app.auth import get_current_user
from app.db import execute, query
from app.logging_utils import log_event
from app.templates import render

router = APIRouter()

VALID_ROLES = {"user", "agent", "admin"}


def require_admin(request: Request):
    """V4 fixed: a single dependency guards every admin route."""
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Forbidden")
    return user


@router.get("/admin")
def admin_page(request: Request, user=Depends(require_admin)):
    users = query("SELECT id, username, role, full_name FROM users ORDER BY id")
    return render(request, "admin.html", users=users)


@router.post("/admin/users/{user_id}/role")
def update_role(
    request: Request,
    user_id: int,
    role: str = Form(...),
    actor=Depends(require_admin),
):
    if role not in VALID_ROLES:
        return RedirectResponse("/admin", status_code=303)

    execute("UPDATE users SET role = %s WHERE id = %s", (role, user_id))
    log_event(
        "admin.role_changed",
        level="warning",
        request_id=getattr(request.state, "request_id", None),
        actor_id=actor["id"],
        target_id=user_id,
        new_role=role,
    )
    return RedirectResponse("/admin", status_code=303)

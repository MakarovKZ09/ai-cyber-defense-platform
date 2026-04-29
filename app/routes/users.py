from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.crud import create_log
from app.database.models import User
from app.utils.roles import get_role_label, require_role, safe_user_id

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/users", response_class=HTMLResponse)
def users_page(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    users = db.query(User).order_by(User.id.asc()).all()

    users_view = [
        {
            "id": user.id,
            "full_name": user.full_name,
            "username": user.username,
            "email": user.email,
            "role": user.role,
            "role_label": get_role_label(user.role),
            "is_active": user.is_active,
            "created_at": user.created_at,
        }
        for user in users
    ]

    return templates.TemplateResponse(
        request,
        "users/users.html",
        {
            "request": request,
            "users": users_view,
            "error": None,
            "success": None,
        },
    )


@router.post("/users/change-role")
def change_user_role(
    request: Request,
    target_user_id: int = Form(...),
    new_role: str = Form(...),
    db: Session = Depends(get_db),
):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    admin_id = safe_user_id(request)

    if new_role not in ["guest", "analyst", "admin"]:
        return RedirectResponse(url="/users", status_code=302)

    target_user = db.query(User).filter(User.id == target_user_id).first()

    if not target_user:
        return RedirectResponse(url="/users", status_code=302)

    old_role = target_user.role
    target_user.role = new_role
    db.commit()

    create_log(
        db=db,
        action="USER_ROLE_CHANGE",
        details=f"Администратор изменил роль пользователя {target_user.username}: {old_role} -> {new_role}",
        user_id=admin_id,
    )

    return RedirectResponse(url="/users", status_code=302)


@router.post("/users/toggle-active")
def toggle_user_active(
    request: Request,
    target_user_id: int = Form(...),
    db: Session = Depends(get_db),
):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    admin_id = safe_user_id(request)
    current_user_id = safe_user_id(request)

    target_user = db.query(User).filter(User.id == target_user_id).first()

    if not target_user:
        return RedirectResponse(url="/users", status_code=302)

    if target_user.id == current_user_id:
        return RedirectResponse(url="/users", status_code=302)

    target_user.is_active = not target_user.is_active
    db.commit()

    status = "активирован" if target_user.is_active else "заблокирован"

    create_log(
        db=db,
        action="USER_STATUS_CHANGE",
        details=f"Пользователь {target_user.username} был {status}",
        user_id=admin_id,
    )

    return RedirectResponse(url="/users", status_code=302)

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.models import Log
from app.utils.roles import require_role, safe_user_id, format_datetime

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


def short_text(value, limit=160):
    if value is None:
        return ""
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "..."


@router.get("/logs", response_class=HTMLResponse)
def logs_page(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin", "analyst"])
    if redirect:
        return redirect

    role = request.cookies.get("role")
    user_id = safe_user_id, format_datetime(request)
    action_filter = request.query_params.get("action", "all")

    query = db.query(Log)

    if role == "analyst":
        query = query.filter(Log.action.in_([
            "CSV_IMPORT",
            "CSV_IMPORT_AUTO_ANALYSIS",
            "MONITOR_PROCESS_NEXT",
            "MONITOR_PROCESS_ALL",
            "AUTO_PROCESS_EVENT",
            "AUTO_PROCESS_ALL_EVENTS",
            "LOGIN_SUCCESS",
            "LOGIN_FAIL",
        ]))

    if action_filter != "all":
        query = query.filter(Log.action == action_filter)

    logs = query.order_by(Log.id.desc()).limit(500).all()

    actions = [
        row[0]
        for row in db.query(Log.action)
        .distinct()
        .order_by(Log.action.asc())
        .all()
        if row[0]
    ]

    logs_view = [
        {
            "id": log.id,
            "user_id": log.user_id,
            "action": log.action,
            "details": short_text(log.details, 220),
            "timestamp": format_datetime(log.timestamp),
        }
        for log in logs
    ]

    return templates.TemplateResponse(
        request,
        "logs/logs.html",
        {
            "request": request,
            "logs": logs_view,
            "role": role,
            "actions": actions,
            "action_filter": action_filter,
        },
    )

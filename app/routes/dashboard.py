from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.crud import count_users, get_recent_logs
from app.database.models import Alert, Prediction, TrafficEvent
from app.utils.roles import (
    get_class_label,
    get_risk_label,
    get_role_label,
    get_severity_label,
    get_status_label,
    format_datetime,
)

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request, db: Session = Depends(get_db)):
    user_id = request.cookies.get("user_id")
    username = request.cookies.get("username")
    role = request.cookies.get("role")

    if not user_id:
        return RedirectResponse(url="/login", status_code=302)

    role_label = get_role_label(role)

    base_context = {
        "request": request,
        "username": username,
        "role": role,
        "role_label": role_label,
        "database_status": "Подключена",
        "model_status": "Демо-режим",
        "email_status": "Готов",
        "api_status": "Активен",
        "monitoring_status": "Готов к запуску",
    }

    if role == "guest":
        base_context.update(
            {
                "total_users": None,
                "total_events": None,
                "total_predictions": None,
                "total_alerts": None,
                "critical_alerts": None,
                "latest_external_events": [],
                "latest_alerts": [],
                "latest_predictions": [],
                "recent_logs": [],
            }
        )

        return templates.TemplateResponse(
            request,
            "dashboard/dashboard.html",
            base_context,
        )

    total_users = count_users(db) if role == "admin" else None
    total_events = db.query(TrafficEvent).count()
    total_predictions = db.query(Prediction).count()
    total_alerts = db.query(Alert).count()
    critical_alerts = db.query(Alert).filter(Alert.severity == "critical").count()

    latest_events = (
        db.query(TrafficEvent)
        .order_by(TrafficEvent.id.desc())
        .limit(5)
        .all()
    )

    latest_alerts = db.query(Alert).order_by(Alert.id.desc()).limit(5).all()
    latest_predictions = db.query(Prediction).order_by(Prediction.id.desc()).limit(5).all()
    recent_logs = get_recent_logs(db, limit=10) if role == "admin" else []

    latest_events_view = [
        {
            "id": event.id,
            "source_name": event.source_name,
            "action_type": event.action_type,
            "status": event.status,
            "status_label": get_status_label(event.status),
        }
        for event in latest_events
    ]

    latest_alerts_view = [
        {
            "id": alert.id,
            "alert_type": alert.alert_type,
            "severity": alert.severity,
            "severity_label": get_severity_label(alert.severity),
            "message": alert.message,
        }
        for alert in latest_alerts
    ]

    latest_predictions_view = [
        {
            "id": prediction.id,
            "event_id": prediction.event_id,
            "predicted_class": prediction.predicted_class,
            "predicted_class_label": get_class_label(prediction.predicted_class),
            "risk_level": prediction.risk_level,
            "risk_level_label": get_risk_label(prediction.risk_level),
        }
        for prediction in latest_predictions
    ]

    base_context.update(
        {
            "total_users": total_users,
            "total_events": total_events,
            "total_predictions": total_predictions,
            "total_alerts": total_alerts,
            "critical_alerts": critical_alerts,
            "latest_external_events": latest_events_view,
            "latest_alerts": latest_alerts_view,
            "latest_predictions": latest_predictions_view,
            "recent_logs": recent_logs,
        }
    )

    return templates.TemplateResponse(
        request,
        "dashboard/dashboard.html",
        base_context,
    )

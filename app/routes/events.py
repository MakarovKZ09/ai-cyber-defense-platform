from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.models import Alert, Prediction, TrafficEvent
from app.database.crud import create_log
from app.utils.roles import (
    get_class_label,
    get_risk_label,
    get_severity_label,
    get_status_label,
    format_datetime,
    require_role,
    safe_user_id,
)

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")


ATTACK_CLASSES = [
    "brute_force",
    "xss_like_attack",
    "sql_injection_like_attack",
    "dos_like_activity",
    "suspicious_activity",
]


def short_text(value, limit=160):
    if value is None:
        return ""
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "..."


@router.get("/events", response_class=HTMLResponse)
def events_page(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin", "analyst", "guest"])
    if redirect:
        return redirect

    role = request.cookies.get("role")
    user_id = safe_user_id(request)

    status_filter = request.query_params.get("status", "all")
    type_filter = request.query_params.get("type", "all")

    query = db.query(TrafficEvent)

    if role == "guest":
        query = query.filter(TrafficEvent.user_id == user_id)

    if role == "analyst":
        query = query.filter(TrafficEvent.action_type != "normal")

    if status_filter != "all":
        query = query.filter(TrafficEvent.status == status_filter)

    if type_filter != "all":
        query = query.filter(TrafficEvent.action_type == type_filter)

    events = query.order_by(TrafficEvent.id.desc()).limit(300).all()

    counter_query = db.query(TrafficEvent)
    if role == "guest":
        counter_query = counter_query.filter(TrafficEvent.user_id == user_id)
    if role == "analyst":
        counter_query = counter_query.filter(TrafficEvent.action_type != "normal")

    total_events = counter_query.count()
    new_events = counter_query.filter(TrafficEvent.status == "new").count()
    processed_events = counter_query.filter(TrafficEvent.status == "processed").count()
    error_events = counter_query.filter(TrafficEvent.status == "error").count()

    event_types = [
        row[0]
        for row in counter_query.with_entities(TrafficEvent.action_type)
        .distinct()
        .order_by(TrafficEvent.action_type.asc())
        .all()
        if row[0]
    ]

    events_view = [
        {
            "id": event.id,
            "timestamp": format_datetime(event.timestamp),
            "source_type": event.source_type,
            "source_name": event.source_name,
            "action_type": event.action_type,
            "destination": event.destination,
            "status": event.status,
            "status_label": get_status_label(event.status),
            "raw_payload": short_text(event.raw_payload, 160),
        }
        for event in events
    ]

    return templates.TemplateResponse(
        request,
        "events/events.html",
        {
            "request": request,
            "events": events_view,
            "role": role,
            "total_events": total_events,
            "new_events": new_events,
            "processed_events": processed_events,
            "error_events": error_events,
            "event_types": event_types,
            "status_filter": status_filter,
            "type_filter": type_filter,
        },
    )


@router.post("/events/clear")
def clear_events(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)

    deleted_count = db.query(TrafficEvent).count()
    db.query(Alert).delete()
    db.query(Prediction).delete()
    db.query(TrafficEvent).delete()
    db.commit()

    create_log(
        db=db,
        action="EVENTS_CLEAR",
        details=f"Администратор очистил все события | количество: {deleted_count}",
        user_id=user_id,
    )

    return RedirectResponse(url="/events", status_code=302)


@router.post("/events/delete/{event_id}")
def delete_single_event(event_id: int, request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)

    event = db.query(TrafficEvent).filter(TrafficEvent.id == event_id).first()

    if event:
        db.delete(event)
        db.commit()

        create_log(
            db=db,
            action="EVENT_DELETE",
            details=f"Администратор удалил событие id={event_id}",
            user_id=user_id,
        )

    return RedirectResponse(url="/events", status_code=302)


@router.get("/predictions", response_class=HTMLResponse)
def predictions_page(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin", "analyst", "guest"])
    if redirect:
        return redirect

    role = request.cookies.get("role")
    user_id = safe_user_id(request)

    query = db.query(Prediction).join(TrafficEvent, Prediction.event_id == TrafficEvent.id)

    if role == "guest":
        query = query.filter(TrafficEvent.user_id == user_id)

    predictions = query.order_by(Prediction.id.desc()).limit(300).all()

    predictions_view = [
        {
            "id": prediction.id,
            "event_id": prediction.event_id,
            "predicted_class": prediction.predicted_class,
            "predicted_class_label": get_class_label(prediction.predicted_class),
            "probability": prediction.probability,
            "risk_level": prediction.risk_level,
            "risk_level_label": get_risk_label(prediction.risk_level),
            "processed_at": format_datetime(prediction.processed_at),
        }
        for prediction in predictions
    ]

    return templates.TemplateResponse(
        request,
        "predictions/predictions.html",
        {
            "request": request,
            "predictions": predictions_view,
            "role": role,
        },
    )


@router.post("/predictions/clear")
def clear_predictions(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)

    deleted_count = db.query(Prediction).count()
    db.query(Alert).delete()
    db.query(Prediction).delete()
    db.commit()

    create_log(
        db=db,
        action="PREDICTIONS_CLEAR",
        details=f"Администратор очистил все предсказания | количество: {deleted_count}",
        user_id=user_id,
    )

    return RedirectResponse(url="/predictions", status_code=302)


@router.post("/predictions/delete/{prediction_id}")
def delete_single_prediction(prediction_id: int, request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)

    prediction = db.query(Prediction).filter(Prediction.id == prediction_id).first()

    if prediction:
        db.delete(prediction)
        db.commit()

        create_log(
            db=db,
            action="PREDICTION_DELETE",
            details=f"Администратор удалил предсказание id={prediction_id}",
            user_id=user_id,
        )

    return RedirectResponse(url="/predictions", status_code=302)


@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin", "analyst"])
    if redirect:
        return redirect

    role = request.cookies.get("role")
    alerts = db.query(Alert).order_by(Alert.id.desc()).limit(300).all()

    alerts_view = [
        {
            "id": alert.id,
            "prediction_id": alert.prediction_id,
            "alert_type": alert.alert_type,
            "severity": alert.severity,
            "severity_label": get_severity_label(alert.severity),
            "message": alert.message,
            "recommendation": alert.recommendation,
            "created_at": format_datetime(alert.created_at),
        }
        for alert in alerts
    ]

    return templates.TemplateResponse(
        request,
        "alerts/alerts.html",
        {
            "request": request,
            "alerts": alerts_view,
            "role": role,
        },
    )


@router.post("/alerts/clear")
def clear_alerts(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)

    deleted_count = db.query(Alert).count()
    db.query(Alert).delete()
    db.commit()

    create_log(
        db=db,
        action="ALERTS_CLEAR",
        details=f"Администратор очистил все предупреждения | количество: {deleted_count}",
        user_id=user_id,
    )

    return RedirectResponse(url="/alerts", status_code=302)


@router.post("/alerts/delete/{alert_id}")
def delete_single_alert(alert_id: int, request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)

    alert = db.query(Alert).filter(Alert.id == alert_id).first()

    if alert:
        db.delete(alert)
        db.commit()

        create_log(
            db=db,
            action="ALERT_DELETE",
            details=f"Администратор удалил предупреждение id={alert_id}",
            user_id=user_id,
        )

    return RedirectResponse(url="/alerts", status_code=302)


@router.post("/security-data/clear-all")
def clear_all_security_data(request: Request, db: Session = Depends(get_db)):
    redirect = require_role(request, ["admin"])
    if redirect:
        return redirect

    user_id = safe_user_id(request)

    alerts_count = db.query(Alert).count()
    predictions_count = db.query(Prediction).count()
    events_count = db.query(TrafficEvent).count()

    db.query(Alert).delete()
    db.query(Prediction).delete()
    db.query(TrafficEvent).delete()
    db.commit()

    create_log(
        db=db,
        action="SECURITY_DATA_CLEAR_ALL",
        details=(
            f"Администратор очистил все данные безопасности | "
            f"события: {events_count}, предсказания: {predictions_count}, предупреждения: {alerts_count}"
        ),
        user_id=user_id,
    )

    return RedirectResponse(url="/dashboard", status_code=302)

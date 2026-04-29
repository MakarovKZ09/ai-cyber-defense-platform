from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.crud import create_log
from app.database.models import TrafficEvent
from app.services.auto_processor import process_single_event

router = APIRouter(prefix="/api/external", tags=["external-api"])


class ExternalEventIn(BaseModel):
    source_name: str
    action_type: str
    destination: str
    raw_payload: str | None = None


@router.post("/event")
def receive_external_event(payload: ExternalEventIn, db: Session = Depends(get_db)):
    event = TrafficEvent(
        timestamp=datetime.utcnow(),
        source_type="external",
        source_name=payload.source_name,
        action_type=payload.action_type,
        destination=payload.destination,
        raw_payload=payload.raw_payload or "",
        status="new",
    )
    db.add(event)
    db.commit()
    db.refresh(event)

    create_log(
        db,
        action="EXTERNAL_EVENT_RECEIVED",
        details=f"Получено внешнее событие | id={event.id} | action={payload.action_type}",
        user_id=None,
    )

    result = process_single_event(db, event, user_id=None)

    return {
        "status": "success",
        "message": "Внешнее событие получено и автоматически обработано",
        "event_id": event.id,
        "predicted_class": result["result"]["predicted_class"] if result else None,
        "risk_level": result["result"]["risk_level"] if result else None,
    }

from datetime import datetime
from typing import Optional

from sqlalchemy.orm import Session

from app.database.models import Log, PasswordReset, TrafficEvent, User


def get_user_by_email(db: Session, email: str) -> Optional[User]:
    return db.query(User).filter(User.email == email).first()


def get_user_by_username(db: Session, username: str) -> Optional[User]:
    return db.query(User).filter(User.username == username).first()


def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    return db.query(User).filter(User.id == user_id).first()


def create_user(
    db: Session,
    full_name: str,
    username: str,
    email: str,
    password_hash: str,
    role: str = "guest",
) -> User:
    user = User(
        full_name=full_name,
        username=username,
        email=email,
        password_hash=password_hash,
        role=role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def create_log(
    db: Session,
    action: str,
    details: str = "",
    user_id: int | None = None,
) -> Log:
    log = Log(
        user_id=user_id,
        action=action,
        details=details,
    )
    db.add(log)
    db.commit()
    db.refresh(log)
    return log


def get_recent_logs(db: Session, limit: int = 10):
    return db.query(Log).order_by(Log.timestamp.desc()).limit(limit).all()


def get_recent_logs_by_user(db: Session, user_id: int, limit: int = 10):
    return (
        db.query(Log)
        .filter(Log.user_id == user_id)
        .order_by(Log.timestamp.desc())
        .limit(limit)
        .all()
    )


def count_users(db: Session) -> int:
    return db.query(User).count()


def create_password_reset(
    db: Session,
    user_id: int,
    reset_token: str,
    expires_at: datetime,
) -> PasswordReset:
    record = PasswordReset(
        user_id=user_id,
        reset_token=reset_token,
        expires_at=expires_at,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def get_password_reset_by_token(db: Session, token: str) -> Optional[PasswordReset]:
    return db.query(PasswordReset).filter(PasswordReset.reset_token == token).first()


def mark_password_reset_used(db: Session, record: PasswordReset) -> None:
    record.used_at = datetime.utcnow()
    db.commit()


def create_traffic_event(
    db: Session,
    source_type: str = "local",
    source_name: str | None = None,
    action_type: str | None = None,
    destination: str | None = None,
    raw_payload: str | None = None,
    status: str = "new",
    user_id: int | None = None,
) -> TrafficEvent:
    event = TrafficEvent(
        source_type=source_type,
        source_name=source_name,
        action_type=action_type,
        destination=destination,
        raw_payload=raw_payload,
        status=status,
        user_id=user_id,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def get_all_traffic_events(db: Session, limit: int = 200):
    return db.query(TrafficEvent).order_by(TrafficEvent.timestamp.desc()).limit(limit).all()


def count_traffic_events(db: Session) -> int:
    return db.query(TrafficEvent).count()


def count_traffic_events_by_status(db: Session, status: str) -> int:
    return db.query(TrafficEvent).filter(TrafficEvent.status == status).count()

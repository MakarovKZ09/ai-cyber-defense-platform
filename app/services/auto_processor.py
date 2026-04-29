from datetime import datetime
from sqlalchemy.orm import Session

from app.database.models import Alert, Prediction, TrafficEvent
from app.database.crud import create_log


def analyze_event_content(event: TrafficEvent):
    combined_text = " ".join([
        str(event.source_name or ""),
        str(event.action_type or ""),
        str(event.destination or ""),
        str(event.raw_payload or ""),
    ]).lower()

    predicted_class = "normal"
    probability = "0.91"
    risk_level = "low"
    create_alert = False
    alert_type = ""
    severity = ""
    message = ""
    recommendation = ""

    if any(keyword in combined_text for keyword in [
        "brute", "multiple_failed_logins", "failed_login", "login_fail"
    ]):
        predicted_class = "brute_force"
        probability = "0.97"
        risk_level = "high"
        create_alert = True
        alert_type = "Попытка brute force"
        severity = "high"
        message = "Обнаружены множественные подозрительные попытки входа."
        recommendation = "Проверьте журнал аутентификации и рассмотрите временную блокировку аккаунта или IP."

    elif any(keyword in combined_text for keyword in [
        "xss", "<script>", "alert('xss')", "script"
    ]):
        predicted_class = "xss_like_attack"
        probability = "0.95"
        risk_level = "high"
        create_alert = True
        alert_type = "XSS-подобная активность"
        severity = "high"
        message = "Обнаружен потенциально опасный XSS-подобный ввод."
        recommendation = "Проверьте валидацию ввода и экранирование пользовательских данных."

    elif any(keyword in combined_text for keyword in [
        "sql", "union select", "' or 1=1", "select password", "injection"
    ]):
        predicted_class = "sql_injection_like_attack"
        probability = "0.96"
        risk_level = "critical"
        create_alert = True
        alert_type = "SQL-injection-подобная активность"
        severity = "critical"
        message = "Обнаружен потенциально опасный SQL-injection-подобный payload."
        recommendation = "Проверьте SQL-запросы, подготовленные выражения и фильтрацию ввода."

    elif any(keyword in combined_text for keyword in [
        "rapid_request", "dos", "flood", "high-frequency", "rate"
    ]):
        predicted_class = "dos_like_activity"
        probability = "0.98"
        risk_level = "critical"
        create_alert = True
        alert_type = "DoS-подобная активность"
        severity = "critical"
        message = "Обнаружено поведение с аномально высокой частотой запросов."
        recommendation = "Проверьте лимиты запросов, rate limiting и источник трафика."

    elif any(keyword in combined_text for keyword in [
        "suspicious", "weird", "anomaly"
    ]):
        predicted_class = "suspicious_activity"
        probability = "0.88"
        risk_level = "medium"
        create_alert = True
        alert_type = "Подозрительная активность"
        severity = "medium"
        message = "Обнаружен подозрительный шаблон поведения."
        recommendation = "Проверьте событие вручную и убедитесь в его легитимности."

    return {
        "predicted_class": predicted_class,
        "probability": probability,
        "risk_level": risk_level,
        "create_alert": create_alert,
        "alert_type": alert_type,
        "severity": severity,
        "message": message,
        "recommendation": recommendation,
    }


def process_single_event(db: Session, event: TrafficEvent, user_id: int | None = None):
    if event.status == "processed":
        return None

    result = analyze_event_content(event)

    prediction = Prediction(
        event_id=event.id,
        predicted_class=result["predicted_class"],
        probability=result["probability"],
        risk_level=result["risk_level"],
        processed_at=datetime.utcnow(),
    )
    db.add(prediction)
    db.flush()

    event.status = "processed"

    created_alert = None
    if result["create_alert"]:
        created_alert = Alert(
            prediction_id=prediction.id,
            alert_type=result["alert_type"],
            severity=result["severity"],
            message=result["message"],
            recommendation=result["recommendation"],
            created_at=datetime.utcnow(),
        )
        db.add(created_alert)

    db.commit()
    db.refresh(prediction)

    create_log(
        db,
        action="AUTO_PROCESS_EVENT",
        details=f"Автообработка события id={event.id} -> {result['predicted_class']}",
        user_id=user_id,
    )

    return {
        "prediction": prediction,
        "alert": created_alert,
        "result": result,
    }


def process_all_new_events(db: Session, user_id: int | None = None):
    events = (
        db.query(TrafficEvent)
        .filter(TrafficEvent.status == "new")
        .order_by(TrafficEvent.id.asc())
        .all()
    )

    processed_count = 0
    for event in events:
        process_single_event(db, event, user_id=user_id)
        processed_count += 1

    create_log(
        db,
        action="AUTO_PROCESS_ALL_EVENTS",
        details=f"Автоматически обработаны все новые события | количество: {processed_count}",
        user_id=user_id,
    )

    return processed_count

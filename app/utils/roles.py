from fastapi import Request
from fastapi.responses import RedirectResponse


ROLE_LABELS = {
    "admin": "Администратор",
    "analyst": "SOC-аналитик",
    "guest": "Гость",
}

CLASS_LABELS = {
    "normal": "Нормальная активность",
    "brute_force": "Brute Force",
    "xss_like_attack": "XSS-подобная атака",
    "sql_injection_like_attack": "SQL-инъекция",
    "dos_like_activity": "DoS-подобная активность",
    "suspicious_activity": "Подозрительная активность",
}

RISK_LABELS = {
    "low": "Низкий",
    "medium": "Средний",
    "high": "Высокий",
    "critical": "Критический",
}

STATUS_LABELS = {
    "new": "Новое",
    "processed": "Обработано",
    "error": "Ошибка",
}

SEVERITY_LABELS = {
    "low": "Низкий",
    "medium": "Средний",
    "high": "Высокий",
    "critical": "Критический",
}


def get_current_role(request: Request) -> str | None:
    return request.cookies.get("role")


def get_current_user_id(request: Request) -> str | None:
    return request.cookies.get("user_id")


def safe_user_id(request: Request) -> int | None:
    user_id = request.cookies.get("user_id")
    try:
        return int(user_id) if user_id else None
    except ValueError:
        return None


def get_role_label(role: str | None) -> str:
    if not role:
        return "Неизвестно"
    return ROLE_LABELS.get(role, role)


def get_class_label(value: str | None) -> str:
    if not value:
        return "Неизвестно"
    return CLASS_LABELS.get(value, value)


def get_risk_label(value: str | None) -> str:
    if not value:
        return "Неизвестно"
    return RISK_LABELS.get(value, value)


def get_status_label(value: str | None) -> str:
    if not value:
        return "Неизвестно"
    return STATUS_LABELS.get(value, value)


def get_severity_label(value: str | None) -> str:
    if not value:
        return "Неизвестно"
    return SEVERITY_LABELS.get(value, value)


def require_login(request: Request):
    if not get_current_user_id(request):
        return RedirectResponse(url="/login", status_code=302)
    return None


def require_role(request: Request, allowed_roles: list[str]):
    user_id = get_current_user_id(request)
    role = get_current_role(request)

    if not user_id:
        return RedirectResponse(url="/login", status_code=302)

    if role not in allowed_roles:
        return RedirectResponse(url="/dashboard", status_code=302)

    return None


def format_datetime(value):
    if not value:
        return ""

    try:
        return value.strftime("%d.%m.%Y %H:%M:%S")
    except Exception:
        return str(value)


def format_datetime(value):
    if not value:
        return ""

    try:
        from datetime import timedelta

        local_time = value + timedelta(hours=5)
        return local_time.strftime("%d.%m.%Y %H:%M:%S")
    except Exception:
        return str(value)

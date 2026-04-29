from itsdangerous import URLSafeTimedSerializer

from app.core.config import SECRET_KEY

serializer = URLSafeTimedSerializer(SECRET_KEY)


def generate_reset_token(email: str) -> str:
    return serializer.dumps(email, salt="password-reset-salt")


def verify_reset_token(token: str, max_age: int = 3600) -> str | None:
    try:
        email = serializer.loads(token, salt="password-reset-salt", max_age=max_age)
        return email
    except Exception:
        return None

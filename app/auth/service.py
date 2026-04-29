from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from app.auth.token_manager import generate_reset_token, verify_reset_token
from app.core.security import hash_password, verify_password
from app.database.crud import (
    create_log,
    create_password_reset,
    create_user,
    get_password_reset_by_token,
    get_user_by_email,
    get_user_by_username,
    mark_password_reset_used,
)
from app.database.models import User


def register_user(
    db: Session,
    full_name: str,
    username: str,
    email: str,
    password: str,
    role: str = "guest",
) -> tuple[bool, str]:
    if get_user_by_email(db, email):
        return False, "Пользователь с таким email уже существует"

    if get_user_by_username(db, username):
        return False, "Пользователь с таким логином уже существует"

    password_hash = hash_password(password)

    user = create_user(
        db=db,
        full_name=full_name,
        username=username,
        email=email,
        password_hash=password_hash,
        role=role,
    )

    create_log(
        db=db,
        action="REGISTER",
        details=f"Зарегистрирован пользователь: {user.email}",
        user_id=user.id,
    )

    return True, "Регистрация прошла успешно"


def authenticate_user(
    db: Session,
    login_value: str,
    password: str,
) -> User | None:
    user = get_user_by_email(db, login_value)

    if not user:
        user = get_user_by_username(db, login_value)

    if not user:
        create_log(
            db=db,
            action="LOGIN_FAILED",
            details=f"Попытка входа неизвестного пользователя: {login_value}",
        )
        return None

    if not user.is_active:
        create_log(
            db=db,
            action="LOGIN_BLOCKED",
            details=f"Попытка входа заблокированного пользователя: {user.email}",
            user_id=user.id,
        )
        return None

    if not verify_password(password, user.password_hash):
        create_log(
            db=db,
            action="LOGIN_FAILED",
            details=f"Неверный пароль для пользователя: {login_value}",
            user_id=user.id,
        )
        return None

    create_log(
        db=db,
        action="LOGIN_SUCCESS",
        details=f"Успешный вход: {user.email}",
        user_id=user.id,
    )

    return user


def create_reset_request(
    db: Session,
    email: str,
    base_url: str,
) -> tuple[bool, str, str | None]:
    user = get_user_by_email(db, email)

    if not user:
        create_log(
            db=db,
            action="PASSWORD_RESET_FAILED",
            details=f"Email не найден: {email}",
        )
        return False, "Пользователь с таким email не найден", None

    if not user.is_active:
        create_log(
            db=db,
            action="PASSWORD_RESET_BLOCKED",
            details=f"Попытка сброса пароля заблокированного пользователя: {email}",
            user_id=user.id,
        )
        return False, "Учетная запись заблокирована. Обратитесь к администратору.", None

    token = generate_reset_token(email)
    expires_at = datetime.utcnow() + timedelta(hours=1)

    create_password_reset(
        db=db,
        user_id=user.id,
        reset_token=token,
        expires_at=expires_at,
    )

    reset_link = f"{base_url}/reset-password?token={token}"

    create_log(
        db=db,
        action="PASSWORD_RESET_REQUEST",
        details=f"Запрошен сброс пароля: {email}",
        user_id=user.id,
    )

    return True, "Ссылка для сброса пароля сформирована", reset_link


def reset_user_password(
    db: Session,
    token: str,
    new_password: str,
) -> tuple[bool, str]:
    email = verify_reset_token(token)

    if not email:
        return False, "Недействительный или просроченный токен"

    user = get_user_by_email(db, email)

    if not user:
        return False, "Пользователь не найден"

    if not user.is_active:
        create_log(
            db=db,
            action="PASSWORD_RESET_BLOCKED",
            details=f"Попытка смены пароля заблокированного пользователя: {email}",
            user_id=user.id,
        )
        return False, "Учетная запись заблокирована. Обратитесь к администратору."

    reset_record = get_password_reset_by_token(db, token)

    if not reset_record:
        return False, "Запись для сброса пароля не найдена"

    if reset_record.used_at is not None:
        return False, "Этот токен уже был использован"

    if reset_record.expires_at < datetime.utcnow():
        return False, "Срок действия токена истек"

    user.password_hash = hash_password(new_password)
    db.commit()

    mark_password_reset_used(db, reset_record)

    create_log(
        db=db,
        action="PASSWORD_RESET_SUCCESS",
        details=f"Пароль изменен: {email}",
        user_id=user.id,
    )

    return True, "Пароль успешно обновлен"

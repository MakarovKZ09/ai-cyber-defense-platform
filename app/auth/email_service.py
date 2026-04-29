def send_reset_email(to_email: str, reset_link: str) -> None:
    print("=" * 60)
    print("СБРОС ПАРОЛЯ")
    print(f"Email: {to_email}")
    print(f"Ссылка для сброса: {reset_link}")
    print("=" * 60)

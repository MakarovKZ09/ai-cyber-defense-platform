from app.core.security import hash_password
from app.database.connection import SessionLocal
from app.database.models import User


def seed_default_users():
    db = SessionLocal()

    users_to_create = [
        {
            "full_name": "System Administrator",
            "username": "admin_user",
            "email": "admin@example.com",
            "password": "Admin123!",
            "role": "admin",
        },
        {
            "full_name": "Research Analyst",
            "username": "researcher_user",
            "email": "researcher@example.com",
            "password": "Research123!",
            "role": "researcher",
        },
        {
            "full_name": "Security Operator",
            "username": "operator_user",
            "email": "operator@example.com",
            "password": "Operator123!",
            "role": "operator",
        },
        {
            "full_name": "Guest User",
            "username": "guest_user",
            "email": "guest@example.com",
            "password": "Guest123!",
            "role": "guest",
        },
    ]

    for user_data in users_to_create:
        existing = db.query(User).filter(User.email == user_data["email"]).first()
        if not existing:
            user = User(
                full_name=user_data["full_name"],
                username=user_data["username"],
                email=user_data["email"],
                password_hash=hash_password(user_data["password"]),
                role=user_data["role"],
                is_active=True,
            )
            db.add(user)

    db.commit()
    db.close()
    print("Default role users seeded successfully.")


if __name__ == "__main__":
    seed_default_users()

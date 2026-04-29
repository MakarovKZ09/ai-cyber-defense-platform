from app.database.connection import Base, engine
from app.database.models import Alert, Log, PasswordReset, Prediction, TrafficEvent, User


def create_tables():
    Base.metadata.create_all(bind=engine)

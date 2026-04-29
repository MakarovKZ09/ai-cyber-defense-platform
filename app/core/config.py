from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
APP_DIR = BASE_DIR / "app"
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "app.db"

SECRET_KEY = "super-secret-key-change-this"
APP_NAME = "AI IDS Main App"

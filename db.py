from urllib.parse import quote_plus

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from config import get_env

MYSQL_USER = get_env("MYSQL_USER")
MYSQL_PASSWORD = get_env("MYSQL_PASSWORD")
# Strip accidental leading "@" from host (common when copying user:pass@host)
MYSQL_HOST = get_env("MYSQL_HOST", "localhost").lstrip("@").strip()
MYSQL_PORT = int(get_env("MYSQL_PORT", "3306"))
MYSQL_DB = get_env("MYSQL_DB")

# URL-encode user/password so special chars (@, :, /, #, etc.) do not break the DSN
DATABASE_URL = (
    f"mysql+pymysql://{quote_plus(MYSQL_USER)}:{quote_plus(MYSQL_PASSWORD)}"
    f"@{MYSQL_HOST}:{MYSQL_PORT}/{MYSQL_DB}"
)

# Create SQLAlchemy engine
engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,       # Avoids stale connections
    pool_recycle=3600,        # Recycles connections every hour
    echo=False                # Set True for SQL debug logs
)

# Session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base class for models
Base = declarative_base()

# Database session helper for Flask routes

# Table creation is handled in app.py after all modules are loaded


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

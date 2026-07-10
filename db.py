import os
from urllib.parse import quote_plus

from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

from config import get_env


def _normalize_mysql_host(host: str) -> str:
    """Strip common copy/paste mistakes from cloud DB host values."""
    host = host.strip()
    if host.startswith("@"):
        host = host[1:]
    # user:pass@host pasted into MYSQL_HOST
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    if "/" in host:
        host = host.split("/", 1)[0]
    if ":" in host and host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return host.strip()


def _build_database_url() -> str:
    database_url = os.getenv("DATABASE_URL", "").strip()
    if database_url:
        return database_url

    mysql_user = get_env("MYSQL_USER")
    mysql_password = get_env("MYSQL_PASSWORD")
    mysql_host = _normalize_mysql_host(get_env("MYSQL_HOST", "localhost"))
    mysql_port = int(get_env("MYSQL_PORT", "3306").split()[0])
    mysql_db = get_env("MYSQL_DB").split()[0]

    return (
        f"mysql+pymysql://{quote_plus(mysql_user)}:{quote_plus(mysql_password)}"
        f"@{mysql_host}:{mysql_port}/{mysql_db}"
    )


DATABASE_URL = _build_database_url()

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

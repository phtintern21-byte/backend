import os
from pathlib import Path

from dotenv import load_dotenv


# Backend package dir (where app.py / .env live) — works for local and cPanel
BACKEND_ROOT = Path(__file__).resolve().parent
ENV_FILE = BACKEND_ROOT / ".env"

# Load local .env when present, while still allowing real environment
# variables from the hosting platform to override these values.
load_dotenv(ENV_FILE)


def get_env(name: str, default: str | None = None) -> str:
    value = os.getenv(name, default)
    if value is None or value == "":
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value.strip()

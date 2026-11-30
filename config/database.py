import os
from pathlib import Path

import psycopg
from dotenv import load_dotenv


_REQUIRED_SETTINGS = {
    "DB_HOST": "host",
    "DB_NAME": "dbname",
    "DB_USER": "user",
    "DB_PASSWORD": "password",
}
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DOTENV_PATH = _PROJECT_ROOT / ".env"


def get_connection():
    # Keep explicit process settings authoritative while supporting launches
    # from any working directory.
    load_dotenv(dotenv_path=_DOTENV_PATH, override=False)

    missing = [name for name in _REQUIRED_SETTINGS if not os.getenv(name)]
    if missing:
        names = ", ".join(missing)
        raise RuntimeError(
            f"Missing required database environment variable(s): {names}. "
            "Set them in the process environment or in the project-root .env "
            "file (copy .env.example and fill it locally). Values are not shown."
        )

    try:
        port = int(os.getenv("DB_PORT", "5432"))
    except ValueError as exc:
        raise RuntimeError("DB_PORT must be an integer") from exc

    settings = {
        target: os.environ[source]
        for source, target in _REQUIRED_SETTINGS.items()
    }
    settings["port"] = port
    return psycopg.connect(**settings)

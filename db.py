import os
import sqlite3
from pathlib import Path

# ESCROW_DB lets tests (or a demo) point at a different database file.
DB_PATH = Path(os.environ.get("ESCROW_DB", "escrow.db"))
SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def connect(path: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_PATH.read_text())
    return conn

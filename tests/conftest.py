"""Test setup. The project folder is itself the Python package (main.py uses
relative imports), so we load it under the name `key_escrow` no matter what
the folder is called on your machine."""
import importlib.util
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "key_escrow", ROOT / "__init__.py", submodule_search_locations=[str(ROOT)])
package = importlib.util.module_from_spec(spec)
sys.modules["key_escrow"] = package
spec.loader.exec_module(package)

from key_escrow import db, main  # noqa: E402

ADMIN = (main.ADMIN_EMAIL, main.DEV_PASSWORD)


@pytest.fixture
def client(tmp_path, monkeypatch):
    """A fresh app with its own empty database for every test."""
    monkeypatch.delenv("ADMIN_PASSWORD", raising=False)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    with TestClient(main.app) as c:  # `with` runs startup, which creates the admin
        yield c


@pytest.fixture
def alice(client):
    """A registered regular user, as a (email, password) pair."""
    creds = ("alice@example.com", "alice-password")
    r = client.post("/register", json={"email": creds[0], "password": creds[1]})
    assert r.status_code == 201
    return creds

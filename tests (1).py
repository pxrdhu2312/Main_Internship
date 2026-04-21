"""
Tests for the Secure Authentication System API.

Run with:
    pip install pytest
    pytest tests.py -v
"""

import json
import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone

# ─── Minimal stubs so app.py can import without a real DB ────────────────────

FAKE_USER = {
    "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "username": "testuser",
    "email": "test@example.com",
    "password": None,          # set in fixture
    "is_active": True,
    "created_at": datetime.now(timezone.utc),
    "last_login": None,
}

import bcrypt
FAKE_USER["password"] = bcrypt.hashpw(b"Test@1234", bcrypt.gensalt(4)).decode()


@pytest.fixture()
def client():
    """Create a Flask test client with DB calls patched out."""
    import app as flask_app

    flask_app.app.config["TESTING"] = True
    flask_app.app.config["JWT_SECRET"] = "test-secret"
    flask_app.app.config["JWT_REFRESH_SECRET"] = "test-refresh"
    flask_app.app.config["JWT_ACCESS_EXPIRES_MINUTES"] = 15
    flask_app.app.config["JWT_REFRESH_EXPIRES_DAYS"] = 7

    with flask_app.app.test_client() as c:
        yield c


# ─── Health ──────────────────────────────────────────────────────────────────

def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    data = r.get_json()
    assert data["status"] == "ok"


# ─── Registration ────────────────────────────────────────────────────────────

def _mock_db_register(monkeypatch, existing=None):
    """Patch get_db for registration tests."""
    import app

    fake_conn = MagicMock()
    fake_cur = MagicMock()
    fake_conn.__enter__ = lambda s: s
    fake_conn.__exit__ = MagicMock(return_value=False)
    fake_cur.__enter__ = lambda s: s
    fake_cur.__exit__ = MagicMock(return_value=False)
    fake_conn.cursor.return_value = fake_cur

    if existing:
        fake_cur.fetchone.side_effect = [existing, None]
    else:
        fake_cur.fetchone.side_effect = [
            None,   # no existing user
            {       # inserted row
                "id": FAKE_USER["id"],
                "username": FAKE_USER["username"],
                "email": FAKE_USER["email"],
                "created_at": FAKE_USER["created_at"],
            },
        ]

    monkeypatch.setattr(app, "get_db", lambda: fake_conn)
    return fake_conn


def test_register_validation_errors(client):
    r = client.post("/api/auth/register",
                    json={"username": "a", "email": "bad", "password": "weak"})
    assert r.status_code == 422
    assert "fields" in r.get_json()


def test_register_success(client, monkeypatch):
    import app

    call_count = [0]
    results = [
        None,           # SELECT existing → none
        {               # INSERT RETURNING
            "id": FAKE_USER["id"],
            "username": FAKE_USER["username"],
            "email": FAKE_USER["email"],
            "created_at": FAKE_USER["created_at"],
        },
        None,           # INSERT refresh_tokens
    ]

    def fake_get_db():
        conn = MagicMock()
        cur = MagicMock()
        cur.__enter__ = lambda s: s
        cur.__exit__ = MagicMock(return_value=False)
        cur.fetchone.side_effect = lambda: results.pop(0) if results else None
        conn.cursor.return_value = cur
        return conn

    monkeypatch.setattr(app, "get_db", fake_get_db)

    r = client.post("/api/auth/register",
                    json={
                        "username": "testuser",
                        "email": "test@example.com",
                        "password": "Test@1234",
                    })
    assert r.status_code == 201
    body = r.get_json()
    assert "access_token" in body
    assert "refresh_token" in body


# ─── Login ───────────────────────────────────────────────────────────────────

def _patch_login(monkeypatch, user=FAKE_USER, rate_limited=False):
    import app
    monkeypatch.setattr(app, "is_rate_limited", lambda *a: rate_limited)
    monkeypatch.setattr(app, "log_attempt", lambda *a: None)

    def fake_get_db():
        conn = MagicMock()
        cur = MagicMock()
        cur.__enter__ = lambda s: s
        cur.__exit__ = MagicMock(return_value=False)
        cur.fetchone.return_value = user
        conn.cursor.return_value = cur
        return conn

    monkeypatch.setattr(app, "get_db", fake_get_db)


def test_login_wrong_password(client, monkeypatch):
    _patch_login(monkeypatch)
    r = client.post("/api/auth/login",
                    json={"email": "test@example.com", "password": "Wrong@999"})
    assert r.status_code == 401


def test_login_rate_limited(client, monkeypatch):
    _patch_login(monkeypatch, rate_limited=True)
    r = client.post("/api/auth/login",
                    json={"email": "test@example.com", "password": "Test@1234"})
    assert r.status_code == 429


def test_login_success(client, monkeypatch):
    _patch_login(monkeypatch)
    r = client.post("/api/auth/login",
                    json={"email": "test@example.com", "password": "Test@1234"})
    assert r.status_code == 200
    body = r.get_json()
    assert "access_token" in body


# ─── Protected profile ───────────────────────────────────────────────────────

def test_profile_no_token(client):
    r = client.get("/api/user/profile")
    assert r.status_code == 401


def test_profile_with_token(client, monkeypatch):
    import app

    # Get a real token
    token = app.create_access_token(FAKE_USER["id"], FAKE_USER["username"])

    def fake_get_db():
        conn = MagicMock()
        cur = MagicMock()
        cur.__enter__ = lambda s: s
        cur.__exit__ = MagicMock(return_value=False)
        cur.fetchone.return_value = FAKE_USER
        conn.cursor.return_value = cur
        return conn

    monkeypatch.setattr(app, "get_db", fake_get_db)

    r = client.get("/api/user/profile",
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.get_json()["user"]["username"] == "testuser"

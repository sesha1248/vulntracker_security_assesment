import os
import sys
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))

import models
from datetime import datetime, timedelta
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from database import Base, get_db  # noqa: E402
from main import app  # noqa: E402

TEST_DB_URL = "sqlite:///./test_vulntracker.db"
engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app, raise_server_exceptions=False)


@pytest.fixture(autouse=True)
def reset_db():
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def register_and_login(username="alice", email="alice@example.com", password="password123"):
    client.post("/auth/register", json={"username": username, "email": email, "password": password})
    resp = client.post("/auth/login", json={"username": username, "password": password})
    return resp.json()["access_token"]


def auth_headers(token):
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_register_user():
    resp = client.post("/auth/register", json={
        "username": "bob",
        "email": "bob@example.com",
        "password": "secret",
    })
    assert resp.status_code == 201
    assert resp.json()["username"] == "bob"


def test_register_duplicate_username():
    payload = {"username": "bob", "email": "bob@example.com", "password": "secret"}
    client.post("/auth/register", json=payload)
    resp = client.post("/auth/register", json={**payload, "email": "bob2@example.com"})
    assert resp.status_code == 400


def test_login_success():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "pw"})
    assert resp.status_code == 200
    assert "access_token" in resp.json()


def test_login_wrong_password():
    client.post("/auth/register", json={"username": "alice", "email": "alice@example.com", "password": "pw"})
    resp = client.post("/auth/login", json={"username": "alice", "password": "wrong"})
    assert resp.status_code == 401


def test_create_scan():
    token = register_and_login()
    resp = client.post("/scans", json={
        "title": "Reflected XSS in search",
        "description": "User input is echoed without sanitisation",
        "severity": "high",
        "affected_component": "GET /search",
    }, headers=auth_headers(token))
    assert resp.status_code == 201
    assert resp.json()["title"] == "Reflected XSS in search"


def test_list_scans():
    token = register_and_login()
    client.post("/scans", json={
        "title": "Test finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token))
    resp = client.get("/scans", headers=auth_headers(token))
    assert resp.status_code == 200
    assert len(resp.json()) == 1


def test_search_scans():
    # TODO: add assertions for search results
    token = register_and_login()
    client.post("/scans", json={
        "title": "SQL Injection via login",
        "severity": "critical",
        "affected_component": "POST /auth/login",
    }, headers=auth_headers(token))
    resp = client.get("/scans/search?q=SQL", headers=auth_headers(token))
    assert resp.status_code == 200


def test_search_scans_treats_sql_injection_as_literal_text():
    token = register_and_login()

    client.post(
        "/scans",
        json={
            "title": "Normal vulnerability",
            "severity": "high",
            "affected_component": "search",
        },
        headers=auth_headers(token),
    )

    response = client.get(
        "/scans/search",
        params={"q": "' OR 1=1 --"},
        headers=auth_headers(token),
    )

    assert response.status_code == 200
    assert response.json()["count"] == 0
    assert response.json()["results"] == []

def test_update_scan_status():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Open redirect",
        "severity": "medium",
        "affected_component": "redirect handler",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.patch(f"/scans/{scan_id}", json={"status": "in_progress"}, headers=auth_headers(token))
    assert resp.status_code == 200
    assert resp.json()["status"] == "in_progress"


def test_delete_scan():
    token = register_and_login()
    scan_id = client.post("/scans", json={
        "title": "Stale finding",
        "severity": "low",
        "affected_component": "misc",
    }, headers=auth_headers(token)).json()["id"]

    resp = client.delete(f"/scans/{scan_id}", headers=auth_headers(token))
    assert resp.status_code == 204


def test_create_and_access_shared_link():
    token = register_and_login()

    scan = client.post("/scans", json={
        "title": "Critical SQL Injection",
        "description": "Database injection vulnerability",
        "severity": "critical",
        "affected_component": "Login API",
    }, headers=auth_headers(token))

    scan_id = scan.json()["id"]

    share = client.post(
        f"/scans/{scan_id}/share",
        json={},
        headers=auth_headers(token),
    )

    assert share.status_code == 200
    assert share.headers["cache-control"] == "no-store"
    assert share.headers["pragma"] == "no-cache"
    assert share.headers["referrer-policy"] == "no-referrer"
    share_url = share.json()["share_url"]
    share_token = share_url.split("/")[-1]

    public_response = client.get(f"/share/{share_token}")

    assert public_response.status_code == 200
    assert public_response.json()["title"] == "Critical SQL Injection"
    assert "owner_id" not in public_response.json()
    assert "remediation_notes" not in public_response.json()


def test_password_protected_shared_link():
    token = register_and_login()

    scan = client.post("/scans", json={
        "title": "Protected Scan",
        "severity": "high",
        "affected_component": "API",
    }, headers=auth_headers(token))

    scan_id = scan.json()["id"]

    share = client.post(
        f"/scans/{scan_id}/share",
        json={"password": "StrongSharePassword123"},
        headers=auth_headers(token),
    )

    share_token = share.json()["share_url"].split("/")[-1]

    assert client.get(f"/share/{share_token}").status_code == 401

    assert client.get(
        f"/share/{share_token}?password=wrong"
    ).status_code == 401

    correct = client.get(
        f"/share/{share_token}",
        params={"password": "StrongSharePassword123"},
    )

    assert correct.status_code == 200


def test_share_link_requires_authentication():
    response = client.post("/scans/1/share", json={})
    assert response.status_code == 403


def test_share_link_rejects_other_users_scan():
    alice_token = register_and_login()

    scan = client.post("/scans", json={
        "title": "Alice private scan",
        "severity": "high",
        "affected_component": "API",
    }, headers=auth_headers(alice_token))

    scan_id = scan.json()["id"]

    bob_token = register_and_login(
        username="bob",
        email="bob@example.com",
    )

    response = client.post(
        f"/scans/{scan_id}/share",
        json={},
        headers=auth_headers(bob_token),
    )

    assert response.status_code == 404


def test_expired_share_link():
    token = register_and_login()

    scan = client.post("/scans", json={
        "title": "Expiring Scan",
        "severity": "medium",
        "affected_component": "API",
    }, headers=auth_headers(token))

    scan_id = scan.json()["id"]

    share = client.post(
        f"/scans/{scan_id}/share",
        json={},
        headers=auth_headers(token),
    )

    share_token = share.json()["share_url"].split("/")[-1]

    db = TestingSessionLocal()
    try:
        token_hash = hashlib.sha256(
            share_token.encode("utf-8")
        ).hexdigest()

        link = db.query(models.SharedLink).filter_by(
            token_hash=token_hash
        ).first()

        link.expires_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    response = client.get(f"/share/{share_token}")

    assert response.status_code == 404


import os
import secrets
import sqlite3

import pytest
from werkzeug.security import generate_password_hash

TEST_FLASK_SECRET = secrets.token_hex(32)
os.environ.setdefault("FLASK_SECRET_KEY", TEST_FLASK_SECRET)

import app as helpdesk


@pytest.fixture
def app(tmp_path, monkeypatch):
    database = tmp_path / "isolated-helpdesk.db"
    monkeypatch.setattr(helpdesk, "DATABASE", str(database))
    helpdesk.app.config.update(TESTING=True, SECRET_KEY=TEST_FLASK_SECRET)
    helpdesk.init_db()

    accounts = {
        "administrator": ("Test Administrator", "admin"),
        "agent_one": ("Test Support One", "support_agent"),
        "agent_two": ("Test Support Two", "support_agent"),
        "agent_four": ("Test Support Four", "support_agent"),
    }
    test_accounts = {}
    conn = sqlite3.connect(database)
    for label, (full_name, role) in accounts.items():
        username = f"pytest-{secrets.token_hex(8)}"
        password = secrets.token_urlsafe(24)
        conn.execute(
            "INSERT INTO users (username, password, full_name, role, is_active) "
            "VALUES (?, ?, ?, ?, 1)",
            (username, generate_password_hash(password), full_name, role),
        )
        test_accounts[label] = {
            "id": conn.execute("SELECT last_insert_rowid()").fetchone()[0],
            "username": username,
            "password": password,
            "full_name": full_name,
            "role": role,
        }
    conn.commit()
    conn.close()
    helpdesk.app.config["TEST_ACCOUNTS"] = test_accounts
    return helpdesk.app


@pytest.fixture
def client(app):
    return app.test_client()


def database_rows(app, sql, parameters=()):
    conn = sqlite3.connect(helpdesk.DATABASE)
    try:
        return conn.execute(sql, parameters).fetchall()
    finally:
        conn.close()


def csrf_token(client, path="/"):
    import re

    response = client.get(path)
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match, f"CSRF token was not rendered at {path} (HTTP {response.status_code})"
    return match.group(1).decode()


def account(client, label):
    return client.application.config["TEST_ACCOUNTS"][label]


def login(client, label="administrator"):
    credentials = account(client, label)
    return client.post(
        "/login",
        data={
            "csrf_token": csrf_token(client, "/login"),
            "username": credentials["username"],
            "password": credentials["password"],
        },
        follow_redirects=False,
    )


def post_csrf(client, path, data=None):
    return client.post(
        path,
        data={"csrf_token": csrf_token(client, "/"), **(data or {})},
        follow_redirects=False,
    )

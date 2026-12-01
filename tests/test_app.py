import secrets
import sqlite3

import pytest

import app as helpdesk
from conftest import account, csrf_token, database_rows, login, post_csrf


def create_ticket(client, issue="Test issue"):
    return post_csrf(
        client,
        "/create-ticket",
        {
            "name": "Test Requester",
            "issue": issue,
            "category": "Hardware",
            "priority": "Medium",
            "description": "Temporary test request",
        },
    )


def ticket_id_for(issue):
    return database_rows(
        helpdesk.app,
        "SELECT id FROM tickets WHERE issue = ?",
        (issue,),
    )[0][0]


def test_login_logout_and_login_required(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 302
    assert "/login" in response.location

    assert login(client).status_code == 302
    assert client.get("/").status_code == 200
    assert post_csrf(client, "/logout").status_code == 302
    assert client.get("/").status_code == 302


def test_invalid_login_and_csrf_protection(client):
    unknown_username = f"unknown-{secrets.token_hex(6)}"
    unknown_password = secrets.token_urlsafe(24)
    response = client.post(
        "/login",
        data={"username": unknown_username, "password": unknown_password},
    )
    assert response.status_code == 400  # Missing CSRF token is rejected.

    response = client.post(
        "/login",
        data={
            "csrf_token": csrf_token(client, "/login"),
            "username": unknown_username,
            "password": unknown_password,
        },
    )
    assert response.status_code == 200
    assert b"Invalid username or password" in response.data


def test_ticket_creation_and_activity_history(client):
    assert login(client).status_code == 302
    assert create_ticket(client, "Create record test").status_code == 302
    ticket_id = ticket_id_for("Create record test")
    assert database_rows(
        helpdesk.app,
        "SELECT activity_type FROM ticket_activity WHERE ticket_id = ?",
        (ticket_id,),
    ) == [("created",)]


def test_dashboard_search_filters_and_ticket_detail_page(client):
    assert login(client).status_code == 302
    create_page = client.get("/create-ticket")
    assert create_page.status_code == 200
    assert b'name="csrf_token"' in create_page.data
    assert b'name="description"' in create_page.data

    create_ticket(client, "Search match request")
    matching_id = ticket_id_for("Search match request")
    create_ticket(client, "Unrelated request")

    response = client.get("/?search=Search+match&status=Open&priority=Medium")
    assert response.status_code == 200
    assert b"Search match request" in response.data
    assert b"Unrelated request" not in response.data

    details = client.get(f"/ticket/{matching_id}")
    assert details.status_code == 200
    assert b"Comments &amp; work notes" in details.data
    assert b"Ticket activity history" in details.data
    assert b"name=\"csrf_token\"" in details.data
    assert b"name=\"assigned_to\"" in details.data


def test_admin_can_add_user_and_user_management_page_shows_status(client):
    assert login(client).status_code == 302
    username = f"pytest-added-{secrets.token_hex(6)}"
    password = secrets.token_urlsafe(24)
    response = post_csrf(
        client,
        "/add-user",
        {
            "username": username,
            "full_name": "New Support Agent",
            "password": password,
            "role": "support_agent",
        },
    )
    assert response.status_code == 302
    assert database_rows(
        helpdesk.app,
        "SELECT username, full_name, role, is_active FROM users WHERE username = ?",
        (username,),
    ) == [(username, "New Support Agent", "support_agent", 1)]
    page = client.get("/users")
    assert b"New Support Agent" in page.data
    assert b"account-active" in page.data


def test_agent_assignment_and_no_duplicate_history(client):
    assert login(client).status_code == 302
    agent = account(client, "agent_four")
    create_ticket(client, "Assignment test")
    ticket_id = ticket_id_for("Assignment test")

    assert post_csrf(
        client, f"/assign-ticket/{ticket_id}", {"assigned_to": agent["username"]}
    ).status_code == 302
    assert post_csrf(
        client, f"/assign-ticket/{ticket_id}", {"assigned_to": agent["username"]}
    ).status_code == 302
    assert database_rows(
        helpdesk.app,
        "SELECT assigned_to, assigned_user_id FROM tickets WHERE id = ?",
        (ticket_id,),
    ) == [(agent["full_name"], agent["id"])]
    assert database_rows(
        helpdesk.app,
        "SELECT activity_type, old_value, new_value FROM ticket_activity "
        "WHERE ticket_id = ? AND activity_type = 'assigned'",
        (ticket_id,),
    ) == [("assigned", "Unassigned", agent["full_name"])]


@pytest.mark.parametrize("account_type", ["missing", "non_agent"])
def test_assignment_rejects_invalid_or_non_agent_accounts(client, account_type):
    assert login(client).status_code == 302
    username = (
        f"unknown-{secrets.token_hex(6)}"
        if account_type == "missing"
        else account(client, "administrator")["username"]
    )
    create_ticket(client, f"Invalid assignment {account_type}")
    ticket_id = ticket_id_for(f"Invalid assignment {account_type}")
    response = post_csrf(
        client, f"/assign-ticket/{ticket_id}", {"assigned_to": username}
    )
    assert response.status_code == 400
    assert database_rows(
        helpdesk.app,
        "SELECT assigned_to, assigned_user_id FROM tickets WHERE id = ?",
        (ticket_id,),
    ) == [("Unassigned", None)]


def test_inactive_agent_cannot_be_assigned(client):
    assert login(client).status_code == 302
    agent = account(client, "agent_four")
    create_ticket(client, "Inactive assignment test")
    ticket_id = ticket_id_for("Inactive assignment test")
    conn = sqlite3.connect(helpdesk.DATABASE)
    conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (agent["id"],))
    conn.commit()
    conn.close()

    response = post_csrf(
        client, f"/assign-ticket/{ticket_id}", {"assigned_to": agent["username"]}
    )
    assert response.status_code == 400


def test_status_updates_are_authorized_and_history_is_not_duplicated(client):
    assert login(client).status_code == 302
    agent_one = account(client, "agent_one")
    create_ticket(client, "Status test")
    ticket_id = ticket_id_for("Status test")
    assert post_csrf(
        client, f"/assign-ticket/{ticket_id}", {"assigned_to": agent_one["username"]}
    ).status_code == 302

    agent = helpdesk.app.test_client()
    assert login(agent, "agent_one").status_code == 302
    assert post_csrf(
        agent, f"/update-status/{ticket_id}", {"status": "In Progress"}
    ).status_code == 302
    assert post_csrf(
        agent, f"/update-status/{ticket_id}", {"status": "In Progress"}
    ).status_code == 302
    assert database_rows(
        helpdesk.app,
        "SELECT old_value, new_value FROM ticket_activity "
        "WHERE ticket_id = ? AND activity_type = 'status_changed'",
        (ticket_id,),
    ) == [("Open", "In Progress")]

    other_agent = helpdesk.app.test_client()
    assert login(other_agent, "agent_two").status_code == 302
    assert post_csrf(
        other_agent, f"/update-status/{ticket_id}", {"status": "Resolved"}
    ).status_code == 403


def test_comment_permissions_empty_comment_and_activity(client):
    assert login(client).status_code == 302
    create_ticket(client, "Comment permissions test")
    ticket_id = ticket_id_for("Comment permissions test")

    assert post_csrf(
        client,
        f"/ticket/{ticket_id}/comments",
        {"comment": "Admin note"},
    ).status_code == 302

    agent = helpdesk.app.test_client()
    assert login(agent, "agent_one").status_code == 302
    for content in ("Unauthorized note", " "):
        assert post_csrf(
            agent,
            f"/ticket/{ticket_id}/comments",
            {"comment": content},
        ).status_code == 403

    before = database_rows(
        helpdesk.app,
        "SELECT (SELECT COUNT(*) FROM ticket_comments WHERE ticket_id = ?), "
        "(SELECT COUNT(*) FROM ticket_activity WHERE ticket_id = ? "
        "AND activity_type = 'comment_added')",
        (ticket_id, ticket_id),
    )[0]
    assert post_csrf(
        client,
        f"/ticket/{ticket_id}/comments",
        {"comment": "   "},
    ).status_code == 302
    after = database_rows(
        helpdesk.app,
        "SELECT (SELECT COUNT(*) FROM ticket_comments WHERE ticket_id = ?), "
        "(SELECT COUNT(*) FROM ticket_activity WHERE ticket_id = ? "
        "AND activity_type = 'comment_added')",
        (ticket_id, ticket_id),
    )[0]
    assert before == after == (1, 1)


def test_user_edit_preserves_password_assignments_and_history(client):
    assert login(client).status_code == 302
    agent = account(client, "agent_one")
    create_ticket(client, "Rename preservation test")
    ticket_id = ticket_id_for("Rename preservation test")
    assert post_csrf(
        client, f"/assign-ticket/{ticket_id}", {"assigned_to": agent["username"]}
    ).status_code == 302

    before_password = database_rows(
        helpdesk.app, "SELECT password FROM users WHERE id = ?", (agent["id"],)
    )[0][0]
    before_history = database_rows(
        helpdesk.app,
        "SELECT actor_name, activity_type, old_value, new_value "
        "FROM ticket_activity WHERE ticket_id = ? ORDER BY id",
        (ticket_id,),
    )
    renamed_username = f"pytest-renamed-{secrets.token_hex(6)}"
    response = post_csrf(
        client,
        f"/edit-user/{agent['id']}",
        {"username": renamed_username, "full_name": "Agent One New"},
    )
    assert response.status_code == 302
    assert database_rows(
        helpdesk.app,
        "SELECT username, full_name, password FROM users WHERE id = ?",
        (agent["id"],),
    )[0] == (renamed_username, "Agent One New", before_password)
    assert database_rows(
        helpdesk.app,
        "SELECT assigned_to, assigned_user_id FROM tickets WHERE id = ?",
        (ticket_id,),
    ) == [("Agent One New", agent["id"])]
    assert database_rows(
        helpdesk.app,
        "SELECT actor_name, activity_type, old_value, new_value "
        "FROM ticket_activity WHERE ticket_id = ? ORDER BY id",
        (ticket_id,),
    ) == before_history


def test_user_deactivation_revokes_login_and_existing_session(client):
    assert login(client).status_code == 302
    agent_account = account(client, "agent_one")
    agent = helpdesk.app.test_client()
    assert login(agent, "agent_one").status_code == 302

    assert post_csrf(client, f"/set-agent-active/{agent_account['id']}/0").status_code == 302
    assert database_rows(
        helpdesk.app, "SELECT is_active FROM users WHERE id = ?", (agent_account["id"],)
    ) == [(0,)]
    assert agent.get("/").status_code == 302

    inactive = helpdesk.app.test_client()
    assert login(inactive, "agent_one").status_code == 200

    assert post_csrf(client, f"/set-agent-active/{agent_account['id']}/1").status_code == 302
    reactivated = helpdesk.app.test_client()
    assert login(reactivated, "agent_one").status_code == 302


def test_admin_accounts_cannot_be_deactivated(client):
    assert login(client).status_code == 302
    administrator = account(client, "administrator")
    assert post_csrf(client, f"/set-agent-active/{administrator['id']}/0").status_code == 403
    assert database_rows(
        helpdesk.app, "SELECT is_active FROM users WHERE id = ?", (administrator["id"],)
    ) == [(1,)]


def test_support_agent_cannot_manage_users(client):
    agent = account(client, "agent_one")
    assert login(client, "agent_one").status_code == 302
    assert client.get("/users").status_code == 403
    assert post_csrf(
        client,
        f"/edit-user/{agent['id']}",
        {"username": f"other-{secrets.token_hex(4)}", "full_name": "Changed"},
    ).status_code == 403


def test_migration_is_idempotent(app):
    before = database_rows(
        app,
        "SELECT id, assigned_to, assigned_user_id FROM tickets ORDER BY id",
    )
    helpdesk.init_db()
    assert database_rows(
        app,
        "SELECT id, assigned_to, assigned_user_id FROM tickets ORDER BY id",
    ) == before


def test_migration_backfills_existing_assignments_and_preserves_history(tmp_path, monkeypatch):
    database = tmp_path / "legacy-valid.db"
    username = f"legacy-{secrets.token_hex(6)}"
    full_name = "Legacy Support Agent"
    conn = sqlite3.connect(database)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL
        );
        CREATE TABLE tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            issue TEXT NOT NULL,
            category TEXT NOT NULL,
            priority TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT DEFAULT 'Open',
            assigned_to TEXT DEFAULT 'Unassigned',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE ticket_comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL,
            author_name TEXT NOT NULL,
            author_role TEXT NOT NULL,
            comment TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE ticket_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL,
            actor_name TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            activity_type TEXT NOT NULL,
            old_value TEXT,
            new_value TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    conn.execute(
        "INSERT INTO users (username, password, full_name, role) VALUES (?, ?, ?, 'support_agent')",
        (username, "existing-password-hash", full_name),
    )
    conn.execute(
        "INSERT INTO tickets (name, issue, category, priority, description, assigned_to) "
        "VALUES ('Requester', 'Existing request', 'Other', 'Low', 'Existing details', ?)",
        (full_name,),
    )
    conn.execute(
        "INSERT INTO ticket_comments (ticket_id, author_name, author_role, comment) "
        "VALUES (1, 'Old Agent Name', 'support_agent', 'Historical note')"
    )
    conn.execute(
        "INSERT INTO ticket_activity (ticket_id, actor_name, actor_role, activity_type) "
        "VALUES (1, 'Old Agent Name', 'support_agent', 'created')"
    )
    conn.commit()
    conn.close()

    monkeypatch.setattr(helpdesk, "DATABASE", str(database))
    helpdesk.init_db()
    conn = sqlite3.connect(database)
    try:
        assert conn.execute(
            "SELECT is_active FROM users WHERE username = ?", (username,)
        ).fetchone() == (1,)
        assert conn.execute(
            "SELECT assigned_to, assigned_user_id FROM tickets WHERE id = 1"
        ).fetchone() == (full_name, 1)
        assert conn.execute("SELECT password FROM users WHERE username = ?", (username,)).fetchone() == (
            "existing-password-hash",
        )
        assert conn.execute("SELECT author_name, comment FROM ticket_comments").fetchall() == [
            ("Old Agent Name", "Historical note")
        ]
        assert conn.execute("SELECT actor_name, activity_type FROM ticket_activity").fetchall() == [
            ("Old Agent Name", "created")
        ]
    finally:
        conn.close()


@pytest.mark.parametrize("mode", ["unmatched", "ambiguous"])
def test_migration_stops_and_rolls_back_unresolvable_assignments(
    tmp_path, monkeypatch, mode
):
    database = tmp_path / f"{mode}.db"
    username = f"legacy-{secrets.token_hex(6)}"
    full_name = "Legacy Support Agent"
    conn = sqlite3.connect(database)
    conn.executescript(
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL
        );
        CREATE TABLE tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            issue TEXT NOT NULL,
            category TEXT NOT NULL,
            priority TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT DEFAULT 'Open',
            assigned_to TEXT DEFAULT 'Unassigned',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        """
    )
    conn.execute(
        "INSERT INTO users (username, password, full_name, role) VALUES (?, ?, ?, 'support_agent')",
        (username, "existing-hash", full_name),
    )
    conn.execute(
        "INSERT INTO tickets (name, issue, category, priority, description, assigned_to) "
        "VALUES ('Requester', 'Migration preflight', 'Other', 'Low', 'Test', ?)",
        (full_name,),
    )
    if mode == "unmatched":
        conn.execute("UPDATE tickets SET assigned_to = ?", ("Missing Agent",))
    else:
        conn.execute(
            "INSERT INTO users (username, password, full_name, role) "
            "VALUES (?, ?, ?, 'support_agent')",
            (f"duplicate-{secrets.token_hex(4)}", "existing-hash", full_name),
        )
    conn.commit()
    conn.close()

    monkeypatch.setattr(helpdesk, "DATABASE", str(database))
    with pytest.raises(RuntimeError, match="Migration stopped"):
        helpdesk.init_db()

    conn = sqlite3.connect(database)
    try:
        user_columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        ticket_columns = {row[1] for row in conn.execute("PRAGMA table_info(tickets)")}
        assert "is_active" not in user_columns
        assert "assigned_user_id" not in ticket_columns
    finally:
        conn.close()

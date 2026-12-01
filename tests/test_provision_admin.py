import secrets
import sqlite3

from werkzeug.security import check_password_hash, generate_password_hash

import app as helpdesk
import provision_admin
from provision_admin import main


def test_initial_admin_provisioning_uses_masked_prompt_and_preserves_local_user(
    tmp_path, monkeypatch
):
    database = tmp_path / "provisioning.db"
    monkeypatch.setattr(helpdesk, "DATABASE", str(database))
    helpdesk.init_db()

    local_username = f"local-agent-{secrets.token_hex(6)}"
    conn = sqlite3.connect(database)
    conn.execute(
        "INSERT INTO users (username, password, full_name, role, is_active) "
        "VALUES (?, ?, ?, 'support_agent', 1)",
        (local_username, generate_password_hash(secrets.token_urlsafe(24)), "Existing Local Agent"),
    )
    conn.commit()
    conn.close()

    admin_username = f"first-admin-{secrets.token_hex(6)}"
    admin_password = secrets.token_urlsafe(24)
    prompts = iter((admin_password, admin_password))
    output = []
    result = main(
        ["--database", str(database)],
        username_prompt=lambda _prompt: admin_username,
        password_prompt=lambda _prompt: next(prompts),
        output=output.append,
    )

    conn = sqlite3.connect(database)
    try:
        rows = conn.execute(
            "SELECT username, password, role, is_active FROM users WHERE role = 'admin'"
        ).fetchall()
        assert rows[0][0] == admin_username
        assert check_password_hash(rows[0][1], admin_password)
        assert rows[0][2:] == ("admin", 1)
        assert conn.execute(
            "SELECT username, full_name, role FROM users WHERE username = ?",
            (local_username,),
        ).fetchone() == (local_username, "Existing Local Agent", "support_agent")
    finally:
        conn.close()

    assert result == 0
    assert admin_password not in " ".join(output)
    assert output == ["Initial administrator account created."]


def test_provisioning_refuses_to_overwrite_existing_administrator(tmp_path, monkeypatch):
    database = tmp_path / "existing-admin.db"
    monkeypatch.setattr(helpdesk, "DATABASE", str(database))
    helpdesk.init_db()
    username = f"current-admin-{secrets.token_hex(6)}"
    password_hash = generate_password_hash(secrets.token_urlsafe(24))
    conn = sqlite3.connect(database)
    conn.execute(
        "INSERT INTO users (username, password, full_name, role, is_active) "
        "VALUES (?, ?, ?, 'admin', 1)",
        (username, password_hash, "Current Administrator"),
    )
    conn.commit()
    conn.close()

    def unexpected_prompt(_prompt):
        raise AssertionError("Provisioning should refuse before asking for a password")

    output = []
    result = main(
        ["--database", str(database)],
        username_prompt=unexpected_prompt,
        password_prompt=unexpected_prompt,
        output=output.append,
    )

    conn = sqlite3.connect(database)
    try:
        assert conn.execute(
            "SELECT username, password FROM users WHERE role = 'admin'"
        ).fetchall() == [(username, password_hash)]
    finally:
        conn.close()
    assert result == 1
    assert output == ["An administrator account already exists; no account was changed."]


def test_provisioning_rejects_password_mismatch_without_creating_admin(
    tmp_path, monkeypatch
):
    database = tmp_path / "mismatch.db"
    monkeypatch.setattr(helpdesk, "DATABASE", str(database))
    helpdesk.init_db()
    passwords = iter((secrets.token_urlsafe(24), secrets.token_urlsafe(24)))
    output = []

    result = main(
        ["--database", str(database)],
        username_prompt=lambda _prompt: f"admin-{secrets.token_hex(6)}",
        password_prompt=lambda _prompt: next(passwords),
        output=output.append,
    )

    conn = sqlite3.connect(database)
    try:
        assert conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone() == (0,)
    finally:
        conn.close()
    assert result == 1
    assert output == ["Passwords did not match; no account was created."]


def test_cli_uses_getpass_for_hidden_password_entry(tmp_path, monkeypatch):
    database = tmp_path / "hidden-input.db"
    admin_username = f"masked-{secrets.token_hex(6)}"
    password = secrets.token_urlsafe(24)
    password_prompts = []
    monkeypatch.setattr("builtins.input", lambda _prompt: admin_username)

    def masked_prompt(prompt):
        password_prompts.append(prompt)
        return password

    monkeypatch.setattr(provision_admin.getpass, "getpass", masked_prompt)
    output = []
    result = main(["--database", str(database)], output=output.append)

    assert result == 0
    assert len(password_prompts) == 2
    assert password not in " ".join(output)

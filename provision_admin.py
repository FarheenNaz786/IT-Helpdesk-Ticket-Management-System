"""Create the first administrator account without storing a default password."""

import argparse
import getpass
import os
import secrets
import sqlite3

# The database setup code imports the Flask application, which requires a key.
# This process-local key is used only if the operator has not configured one.
os.environ.setdefault("FLASK_SECRET_KEY", secrets.token_hex(32))

import app as helpdesk
from werkzeug.security import generate_password_hash


def main(
    argv=None,
    *,
    username_prompt=None,
    password_prompt=None,
    output=None,
):
    parser = argparse.ArgumentParser(
        description="Securely provision the first administrator account."
    )
    parser.add_argument(
        "--database",
        default=helpdesk.DATABASE,
        help="SQLite database path (defaults to the application's database).",
    )
    args = parser.parse_args(argv)

    username_prompt = username_prompt or input
    password_prompt = password_prompt or getpass.getpass
    output = output or print

    original_database = helpdesk.DATABASE
    helpdesk.DATABASE = args.database
    try:
        # Initializes a fresh schema when needed, but does not seed or alter
        # existing accounts. The schema migration itself is idempotent.
        helpdesk.init_db()

        conn = helpdesk.get_db_connection()
        existing_admin = conn.execute(
            "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
        conn.close()
        if existing_admin:
            output("An administrator account already exists; no account was changed.")
            return 1

        username = username_prompt("Administrator username: ").strip()
        password = password_prompt("Administrator password: ")
        confirmation = password_prompt("Confirm administrator password: ")

        if not username:
            output("Username cannot be empty; no account was created.")
            return 1
        if len(password) < 12:
            output("Use a password with at least 12 characters; no account was created.")
            return 1
        if password != confirmation:
            output("Passwords did not match; no account was created.")
            return 1

        conn = helpdesk.get_db_connection()
        try:
            # Serialize concurrent provisioning attempts and repeat both checks
            # after acquiring the write lock.
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute(
                "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1"
            ).fetchone():
                conn.rollback()
                output("An administrator account already exists; no account was changed.")
                return 1
            if conn.execute(
                "SELECT 1 FROM users WHERE username = ? LIMIT 1",
                (username,),
            ).fetchone():
                conn.rollback()
                output("That username is already in use; no account was changed.")
                return 1

            conn.execute(
                """INSERT INTO users (username, password, full_name, role, is_active)
                   VALUES (?, ?, ?, 'admin', 1)""",
                (username, generate_password_hash(password), username),
            )
            conn.commit()
        except sqlite3.Error:
            conn.rollback()
            output("Administrator setup failed; existing accounts were not changed.")
            return 1
        finally:
            conn.close()

        output("Initial administrator account created.")
        return 0
    finally:
        helpdesk.DATABASE = original_database


if __name__ == "__main__":
    raise SystemExit(main())

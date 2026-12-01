
import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
secret_key = os.environ.get("FLASK_SECRET_KEY")
if not secret_key:
    raise RuntimeError("FLASK_SECRET_KEY environment variable is required")
app.config["SECRET_KEY"] = secret_key
csrf = CSRFProtect(app)
DATABASE = "helpdesk.db"


@app.before_request
def require_login():
    allowed_endpoints = {"login", "static"}

    if "user_id" not in session:
        if request.endpoint in allowed_endpoints:
            return
        return redirect(url_for("login"))

    # Refresh the session from the database on every request. This both picks
    # up renamed accounts and immediately ends sessions for deactivated users.
    conn = get_db_connection()
    user = conn.execute(
        "SELECT id, username, full_name, role, is_active FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()
    conn.close()

    if user is None or not user["is_active"]:
        session.clear()
        if request.endpoint in allowed_endpoints:
            return
        return redirect(url_for("login"))

    session["username"] = user["username"]
    session["full_name"] = user["full_name"]
    session["role"] = user["role"]


# Connect to the database
def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def migrate_user_management_schema(conn):
    """Safely add account status and stable ticket assignment references."""
    user_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(users)").fetchall()
    }
    if "is_active" not in user_columns:
        conn.execute(
            "ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1 "
            "CHECK (is_active IN (0, 1))"
        )

    ticket_columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(tickets)").fetchall()
    }
    if "assigned_user_id" not in ticket_columns:
        conn.execute(
            "ALTER TABLE tickets ADD COLUMN assigned_user_id INTEGER "
            "REFERENCES users(id)"
        )

    tickets = conn.execute(
        "SELECT id, assigned_to, assigned_user_id FROM tickets ORDER BY id"
    ).fetchall()
    resolved_assignments = []

    # Validate every pre-existing assignment before filling any missing IDs.
    for ticket in tickets:
        assigned_name = ticket["assigned_to"] or "Unassigned"
        assigned_id = ticket["assigned_user_id"]

        if assigned_name == "Unassigned":
            if assigned_id is not None:
                raise RuntimeError(
                    f"Ticket {ticket['id']} is marked Unassigned but has "
                    "an assigned user ID. Migration stopped."
                )
            continue

        if assigned_id is not None:
            user = conn.execute(
                "SELECT id, full_name, role FROM users WHERE id = ?",
                (assigned_id,)
            ).fetchone()
            if user is None or user["role"] != "support_agent" or user["full_name"] != assigned_name:
                raise RuntimeError(
                    f"Ticket {ticket['id']} assignment does not match its "
                    "support-agent account. Migration stopped."
                )
            continue

        matches = conn.execute(
            "SELECT id FROM users WHERE full_name = ? AND role = 'support_agent'",
            (assigned_name,)
        ).fetchall()
        if len(matches) != 1:
            reason = "unmatched" if not matches else "ambiguous"
            raise RuntimeError(
                f"Ticket {ticket['id']} assignment {assigned_name!r} is "
                f"{reason}. Migration stopped without guessing."
            )
        resolved_assignments.append((matches[0]["id"], ticket["id"]))

    conn.executemany(
        "UPDATE tickets SET assigned_user_id = ? WHERE id = ?",
        resolved_assignments
    )

# Create the tickets table

def init_db():
    conn = get_db_connection()
    # Keep schema changes and data backfills in one transaction so a failed
    # assignment preflight leaves no partial migration behind.
    conn.execute("BEGIN")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            issue TEXT NOT NULL,
            category TEXT NOT NULL,
            priority TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT DEFAULT 'Open',
            assigned_to TEXT DEFAULT 'Unassigned',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Check whether assigned_to column already exists
    columns = [
        row["name"]
        for row in conn.execute("PRAGMA table_info(tickets)").fetchall()
    ]

    # Add the column to an existing database if necessary
    if "assigned_to" not in columns:
        conn.execute(
            "ALTER TABLE tickets ADD COLUMN assigned_to TEXT DEFAULT 'Unassigned'"
        )

    # Create users table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    # Create ticket comments table
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ticket_comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL,
            author_name TEXT NOT NULL,
            author_role TEXT NOT NULL,
            comment TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (ticket_id) REFERENCES tickets(id)
                ON DELETE CASCADE
        )
    """)

    # Create the ticket activity history table without changing existing tables.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ticket_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL,
            actor_name TEXT NOT NULL,
            actor_role TEXT NOT NULL,
            activity_type TEXT NOT NULL,
            old_value TEXT,
            new_value TEXT,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (ticket_id) REFERENCES tickets(id)
                ON DELETE CASCADE
        )
    """)

    try:
        migrate_user_management_schema(conn)
        conn.commit()
    except Exception:
        conn.rollback()
        conn.close()
        raise

    conn.close()


def log_ticket_activity(conn, ticket_id, activity_type, old_value=None, new_value=None):
    """Add one audit entry to the same transaction as its ticket change."""
    conn.execute(
        """INSERT INTO ticket_activity
           (ticket_id, actor_name, actor_role, activity_type, old_value, new_value)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (
            ticket_id,
            session.get("full_name"),
            session.get("role"),
            activity_type,
            old_value,
            new_value
        )
    )


# Dashboard with search and filters
@app.route("/")

def home():
    conn = get_db_connection()

    # Get search and filter values
    search = request.args.get("search", "").strip()
    status_filter = request.args.get("status", "")
    priority_filter = request.args.get("priority", "")

    # Agents can only access their assigned tickets
    role = session.get("role")
    user_id = session.get("user_id")

    if role == "admin":
        all_tickets = conn.execute(
            "SELECT * FROM tickets ORDER BY id DESC"
        ).fetchall()
    else:
        all_tickets = conn.execute(
            "SELECT * FROM tickets WHERE assigned_user_id = ? ORDER BY id DESC",
            (user_id,)
        ).fetchall()

    # Dashboard statistics
    total = len(all_tickets)
    open_count = sum(t["status"] == "Open" for t in all_tickets)
    progress_count = sum(t["status"] == "In Progress" for t in all_tickets)
    resolved_count = sum(t["status"] == "Resolved" for t in all_tickets)

    # Build search query
    query = "SELECT * FROM tickets WHERE 1=1"
    params = []

    # Restrict agents to their own assigned tickets
    if role != "admin":
        query += " AND assigned_user_id = ?"
        params.append(user_id)

    if search:
        query += " AND (name LIKE ? OR issue LIKE ?)"
        params.extend([f"%{search}%", f"%{search}%"])

    if status_filter:
        query += " AND status = ?"
        params.append(status_filter)

    if priority_filter:
        query += " AND priority = ?"
        params.append(priority_filter)

    query += " ORDER BY id DESC"

    tickets = conn.execute(query, params).fetchall()

    conn.close()

    return render_template(
        "index.html",
        tickets=tickets,
        total=total,
        open_count=open_count,
        progress_count=progress_count,
        resolved_count=resolved_count,
        search=search,
        status_filter=status_filter,
        priority_filter=priority_filter
    )




# Create ticket
@app.route("/create-ticket", methods=["GET", "POST"])
def create_ticket():

    if request.method == "POST":

        name = request.form["name"].strip()
        issue = request.form["issue"].strip()
        category = request.form["category"]
        priority = request.form["priority"]
        description = request.form["description"].strip()

        if not all([name, issue, category, priority, description]):
            return "Please complete all fields.", 400

        conn = get_db_connection()

        try:
            cursor = conn.execute("""
                INSERT INTO tickets
                (name, issue, category, priority, description)
                VALUES (?, ?, ?, ?, ?)
            """, (name, issue, category, priority, description))

            ticket_id = cursor.lastrowid
            log_ticket_activity(conn, ticket_id, "created")
            conn.commit()
        except sqlite3.Error:
            conn.rollback()
            conn.close()
            return "Could not create the ticket and its activity record.", 500

        conn.close()

        return redirect(url_for("home"))

    return render_template("create_ticket.html")


# Update ticket status
@app.route("/update-status/<int:ticket_id>", methods=["POST"])
def update_status(ticket_id):

    new_status = request.form.get("status", "")

    allowed_statuses = ["Open", "In Progress", "Resolved"]

    if new_status not in allowed_statuses:
        return "Invalid status", 400

    conn = get_db_connection()

    ticket = conn.execute(
        "SELECT * FROM tickets WHERE id = ?",
        (ticket_id,)
    ).fetchone()

    if ticket is None:
        conn.close()
        return "Ticket not found", 404

    # Admin can update every ticket.
    # Agents can update only their assigned tickets.
    if session.get("role") != "admin":
        if ticket["assigned_user_id"] != session.get("user_id"):
            conn.close()
            return "Access denied: This ticket is not assigned to you.", 403

    if ticket["status"] != new_status:
        try:
            conn.execute(
                "UPDATE tickets SET status = ? WHERE id = ?",
                (new_status, ticket_id)
            )
            log_ticket_activity(
                conn, ticket_id, "status_changed", ticket["status"], new_status
            )
            conn.commit()
        except sqlite3.Error:
            conn.rollback()
            conn.close()
            return "Could not update the ticket status and its activity record.", 500

    conn.close()

    return redirect(url_for("home"))

# Assign ticket to support staff
@app.route("/assign-ticket/<int:ticket_id>", methods=["POST"])

def assign_ticket(ticket_id):

    # Only admin can assign tickets
    if session.get("role") != "admin":
        return "Access denied: Admin permission required.", 403

    selected_agent = request.form.get("assigned_to", "")

    conn = get_db_connection()

    ticket = conn.execute(
        "SELECT id, assigned_to, assigned_user_id FROM tickets WHERE id = ?",
        (ticket_id,)
    ).fetchone()

    if ticket is None:
        conn.close()
        return "Ticket not found", 404

    if selected_agent == "Unassigned":
        assigned_to = "Unassigned"
        assigned_user_id = None
    else:
        agent = conn.execute(
            "SELECT id, full_name FROM users "
            "WHERE username = ? AND role = 'support_agent' AND is_active = 1",
            (selected_agent,)
        ).fetchone()

        if agent is None:
            conn.close()
            return "Invalid support agent", 400

        # Keep the existing tickets and activity history format, which stores
        # the agent's display name in assigned_to.
        assigned_to = agent["full_name"]
        assigned_user_id = agent["id"]

    if (ticket["assigned_to"], ticket["assigned_user_id"]) != (assigned_to, assigned_user_id):
        try:
            conn.execute(
                "UPDATE tickets SET assigned_to = ?, assigned_user_id = ? WHERE id = ?",
                (assigned_to, assigned_user_id, ticket_id)
            )
            log_ticket_activity(
                conn, ticket_id, "assigned", ticket["assigned_to"], assigned_to
            )
            conn.commit()
        except sqlite3.Error:
            conn.rollback()
            conn.close()
            return "Could not assign the ticket and save its activity record.", 500

    conn.close()

    return redirect(url_for("ticket_details", ticket_id=ticket_id))


# View individual ticket details

@app.route("/ticket/<int:ticket_id>")
def ticket_details(ticket_id):

    conn = get_db_connection()

    ticket = conn.execute(
        "SELECT * FROM tickets WHERE id = ?",
        (ticket_id,)
    ).fetchone()

    if ticket is None:
        conn.close()
        return "Ticket not found", 404

    role = session.get("role")
    if role != "admin":
        if role != "support_agent" or ticket["assigned_user_id"] != session.get("user_id"):
            conn.close()
            return "Access denied: This ticket is not assigned to you.", 403

    comments = conn.execute(
        """SELECT author_name, author_role, comment, created_at
           FROM ticket_comments
           WHERE ticket_id = ?
           ORDER BY created_at ASC, id ASC""",
        (ticket_id,)
    ).fetchall()

    activities = conn.execute(
        """SELECT actor_name, actor_role, activity_type, old_value, new_value, created_at
           FROM ticket_activity
           WHERE ticket_id = ?
           ORDER BY created_at ASC, id ASC""",
        (ticket_id,)
    ).fetchall()

    agents = conn.execute(
        """SELECT username, full_name FROM users
           WHERE role = 'support_agent' AND is_active = 1""" +
        " ORDER BY full_name"
    ).fetchall()

    conn.close()

    return render_template(
        "ticket_details.html",
        ticket=ticket,
        agents=agents,
        comments=comments,
        activities=activities
    )


@app.route("/ticket/<int:ticket_id>/comments", methods=["POST"])
def add_ticket_comment(ticket_id):
    comment_text = request.form.get("comment", "").strip()

    conn = get_db_connection()
    ticket = conn.execute(
        "SELECT assigned_user_id FROM tickets WHERE id = ?",
        (ticket_id,)
    ).fetchone()

    if ticket is None:
        conn.close()
        return "Ticket not found", 404

    role = session.get("role")
    full_name = session.get("full_name")
    if role != "admin":
        if role != "support_agent" or ticket["assigned_user_id"] != session.get("user_id"):
            conn.close()
            return "Access denied: This ticket is not assigned to you.", 403

    if not comment_text:
        conn.close()
        flash("Please enter a comment before submitting.", "error")
        return redirect(url_for("ticket_details", ticket_id=ticket_id))

    try:
        conn.execute(
            """INSERT INTO ticket_comments
               (ticket_id, author_name, author_role, comment)
               VALUES (?, ?, ?, ?)""",
            (ticket_id, full_name, role, comment_text)
        )
        log_ticket_activity(conn, ticket_id, "comment_added")
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        conn.close()
        return "Could not save the comment and its activity record.", 500

    conn.close()

    flash("Your comment was added successfully.", "success")
    return redirect(url_for("ticket_details", ticket_id=ticket_id))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db_connection()

        user = conn.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        conn.close()

        if user and user["is_active"] and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]

            return redirect(url_for("home"))

        return render_template(
            "login.html",
            error="Invalid username or password"
        )

    return render_template("login.html")




@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/users")
def manage_users():

    # Only Admin can manage users
    if session.get("role") != "admin":
        return "Access denied: Admin permission required.", 403

    conn = get_db_connection()

    users = conn.execute(
        "SELECT id, username, full_name, role, is_active FROM users ORDER BY id DESC"
    ).fetchall()

    conn.close()

    return render_template("users.html", users=users)

@app.route("/add-user", methods=["POST"])
def add_user():

    # Only Admin can add users
    if session.get("role") != "admin":
        return "Access denied: Admin permission required.", 403

    username = request.form.get("username", "").strip()
    full_name = request.form.get("full_name", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "")

    allowed_roles = ["admin", "support_agent"]

    if not username or not full_name or not password:
        return "All fields are required.", 400

    if len(password) < 8:
        return "Password must contain at least 8 characters.", 400

    if role not in allowed_roles:
        return "Invalid user role.", 400

    hashed_password = generate_password_hash(password)

    conn = get_db_connection()

    try:
        conn.execute(
            """INSERT INTO users (username, password, full_name, role)
               VALUES (?, ?, ?, ?)""",
            (username, hashed_password, full_name, role)
        )

        conn.commit()

    except sqlite3.IntegrityError:
        conn.close()
        return "Username already exists. Choose another username.", 400

    conn.close()

    return redirect(url_for("manage_users"))


@app.route("/edit-user/<int:user_id>", methods=["POST"])
def edit_user(user_id):
    if session.get("role") != "admin":
        return "Access denied: Admin permission required.", 403

    username = request.form.get("username", "").strip()
    full_name = request.form.get("full_name", "").strip()
    if not username or not full_name:
        return "Username and full name are required.", 400

    conn = get_db_connection()
    user = conn.execute(
        "SELECT id, username, full_name, role FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()
    if user is None:
        conn.close()
        return "User not found", 404

    try:
        conn.execute(
            "UPDATE users SET username = ?, full_name = ? WHERE id = ?",
            (username, full_name, user_id)
        )
        if user["role"] == "support_agent" and user["full_name"] != full_name:
            conn.execute(
                "UPDATE tickets SET assigned_to = ? WHERE assigned_user_id = ?",
                (full_name, user_id)
            )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.rollback()
        conn.close()
        return "Username already exists. Choose another username.", 400
    except sqlite3.Error:
        conn.rollback()
        conn.close()
        return "Could not update the user.", 500

    conn.close()
    flash("User details updated successfully.", "success")
    return redirect(url_for("manage_users"))


@app.route("/set-agent-active/<int:user_id>/<int:active>", methods=["POST"])
def set_agent_active(user_id, active):
    if session.get("role") != "admin":
        return "Access denied: Admin permission required.", 403
    if active not in (0, 1):
        return "Invalid account status.", 400

    conn = get_db_connection()
    user = conn.execute(
        "SELECT id, role, is_active FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()
    if user is None:
        conn.close()
        return "User not found", 404
    if user["role"] != "support_agent":
        conn.close()
        return "Only support-agent accounts can be deactivated or reactivated.", 403

    conn.execute(
        "UPDATE users SET is_active = ? WHERE id = ?",
        (active, user_id)
    )
    conn.commit()
    conn.close()
    flash(
        "Support agent reactivated." if active else "Support agent deactivated.",
        "success"
    )
    return redirect(url_for("manage_users"))

if __name__ == "__main__":
    init_db()
    debug_mode = os.environ.get("FLASK_DEBUG", "false").strip().lower() in {"1", "true", "yes", "on"}
    app.run(debug=debug_mode)

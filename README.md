# IT Helpdesk & Ticket Management System

A small Flask application for tracking IT support requests from submission through assignment and resolution. It includes separate administrator and support-agent access, ticket history, and a local SQLite database.

> **Account setup:** a fresh database starts without user accounts. Create the first administrator with the one-time provisioning command below. Existing local accounts are preserved; initialization no longer creates accounts with built-in passwords.

## Features

- Administrator and support-agent login, logout, and role-based access
- Create tickets and view a role-filtered dashboard
- Search and filter tickets by status and priority
- Assign and reassign tickets to active support agents
- Update ticket status
- Add ticket comments and work notes
- View ticket activity history
- Administer users, including editing details and deactivating/reactivating support agents
- CSRF protection for forms
- SQLite persistence

## Technologies

- Python and Flask
- SQLite
- HTML, CSS, and JavaScript
- Flask-WTF for CSRF protection
- Werkzeug password hashing

## Install on Windows

Open PowerShell in the project folder. Python 3.10 or newer is recommended.

```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
```

If PowerShell blocks activation, you can use the virtual environment interpreter directly:

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Configure and run

The application requires `FLASK_SECRET_KEY`. Set a fresh random value in the current PowerShell session, then start Flask:

```powershell
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
python provision_admin.py
python app.py
```

The provisioning command asks for the administrator username, then prompts for a password and confirmation without showing the password as you type. It creates an administrator only if the database does not already contain one. It never resets existing accounts. Open the local address printed by Flask in your browser after starting the application.

For another database file, pass its path explicitly:

```powershell
python provision_admin.py --database .\helpdesk-local.db
```

There are no shared demo credentials. Use the administrator account provisioned locally, then create any needed support-agent accounts from User Management. If your existing database already has an administrator, the provisioning command refuses to create another; existing local accounts and passwords remain unchanged.

## Screenshots

Add current screenshots here before publishing the project. Use sanitized demo data only.

| Page | Screenshot |
| --- | --- |
| Dashboard | `docs/screenshots/dashboard.png` |
| Ticket details and activity | `docs/screenshots/ticket-details.png` |
| User management | `docs/screenshots/user-management.png` |

## Tests

Install development dependencies and run the automated suite:

```powershell
pip install -r requirements-dev.txt
pytest
```

Tests use isolated temporary SQLite databases. Do not point the test suite at the original `helpdesk.db`.

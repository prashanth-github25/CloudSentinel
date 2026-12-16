from flask import session
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import os
import sqlite3

from datetime import datetime, timezone

from flask import (
    Flask, render_template, request,
    redirect, url_for, send_from_directory,
    flash, abort
)

from werkzeug.utils import secure_filename


app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "temporary-development-key"
)

UPLOAD_FOLDER = "uploads"
DATABASE = "cloudsentinel.db"

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024

os.makedirs(UPLOAD_FOLDER, exist_ok=True)


# DATABASE INITIALIZATION
def init_db():

    with sqlite3.connect(DATABASE) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                filename TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                description TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
            )
        """)


# RECORD AN ACTIVITY
def log_activity(action, filename):

    username = session.get("username", "unknown")

    timestamp = datetime.now(timezone.utc).isoformat(
        timespec="seconds"
    )

    with sqlite3.connect(DATABASE) as conn:

        conn.execute("""
            INSERT INTO audit_logs
            (username, action, filename, timestamp)
            VALUES (?, ?, ?, ?)
        """, (username, action, filename, timestamp))



def detect_suspicious_activity(username):

    with sqlite3.connect(DATABASE) as conn:

        result = conn.execute("""
            SELECT COUNT(*)
            FROM audit_logs
            WHERE username = ?
            AND action = 'DOWNLOAD'
            AND datetime(timestamp) >= datetime('now', '-2 minutes')
        """, (username,)).fetchone()

        download_count = result[0]

        if download_count >= 10:

            existing_alert = conn.execute("""
                SELECT id
                FROM security_alerts
                WHERE username = ?
                AND alert_type = 'BULK_DOWNLOAD'
                AND datetime(timestamp) >= datetime('now', '-2 minutes')
            """, (username,)).fetchone()

            if not existing_alert:

                timestamp = datetime.now(timezone.utc).isoformat(
                    timespec="seconds"
                )

                conn.execute("""
                    INSERT INTO security_alerts
                    (username, alert_type, description, timestamp)
                    VALUES (?, ?, ?, ?)
                """, (
                    username,
                    "BULK_DOWNLOAD",
                    f"{download_count} downloads detected within 2 minutes",
                    timestamp
                ))

                print("SECURITY ALERT: Suspicious bulk downloading detected!")


def login_required(route_function):

    @wraps(route_function)
    def wrapper(*args, **kwargs):

        if "username" not in session:
            flash("Please log in to access this page.")
            return redirect(url_for("login"))

        return route_function(*args, **kwargs)

    return wrapper


def admin_required(route_function):

    @wraps(route_function)
    def wrapper(*args, **kwargs):

        username = session.get("username")

        if not username:
            flash("Please log in first.")
            return redirect(url_for("login"))

        # Check the user's current role in the database
        with sqlite3.connect(DATABASE) as conn:

            user = conn.execute("""
                SELECT role
                FROM users
                WHERE username = ?
            """, (username,)).fetchone()

        if not user:
            session.clear()
            flash("User account not found.")
            return redirect(url_for("login"))

        if user[0] != "admin":
            flash("Access denied. Administrator privileges required.")
            return redirect(url_for("home"))

        return route_function(*args, **kwargs)

    return wrapper

# HOME PAGE
@app.route("/")
@login_required
def home():
    username = session.get("username")

    with sqlite3.connect(DATABASE) as conn:
        user = conn.execute("""
            SELECT role FROM users WHERE username = ?
        """, (username,)).fetchone()

        is_admin = user and user[0] == "admin"

        alert_count = 0

        if is_admin:
            alert_count = conn.execute("""
                SELECT COUNT(*) FROM security_alerts
            """).fetchone()[0]

    return render_template(
        "home.html",
        alert_count=alert_count,
        is_admin=is_admin
    )



# FILE MANAGEMENT
@app.route("/files", methods=["GET", "POST"])
@login_required
def files():

    if request.method == "POST":

        uploaded_file = request.files.get("file")

        if not uploaded_file or uploaded_file.filename == "":
            flash("Please select a file.")
            return redirect(url_for("files"))

        filename = secure_filename(uploaded_file.filename)

        if not filename:
            flash("Invalid filename.")
            return redirect(url_for("files"))

        uploaded_file.save(
            os.path.join(app.config["UPLOAD_FOLDER"], filename)
        )

        log_activity("UPLOAD", filename)

        flash("File uploaded successfully!")

        return redirect(url_for("files"))

    file_list = os.listdir(app.config["UPLOAD_FOLDER"])

    return render_template("files.html", files=file_list)


# DOWNLOAD FILE
@app.route("/download/<filename>")
@login_required
def download(filename):

    file_path = os.path.join(
        app.config["UPLOAD_FOLDER"], filename
    )

    if not os.path.isfile(file_path):
        abort(404)

    log_activity("DOWNLOAD", filename)

    detect_suspicious_activity(session["username"])

    return send_from_directory(
        app.config["UPLOAD_FOLDER"],
        filename,
        as_attachment=True
    )


# VIEW AUDIT LOGS
@app.route("/audit-logs")
@login_required
@admin_required
def audit_logs():

    with sqlite3.connect(DATABASE) as conn:

        conn.row_factory = sqlite3.Row

        logs = conn.execute("""
            SELECT * FROM audit_logs
            ORDER BY id DESC
            LIMIT 100
        """).fetchall()

    return render_template("audit_logs.html", logs=logs)

@app.route("/security-alerts")
@login_required
@admin_required
def security_alerts():

    with sqlite3.connect(DATABASE) as conn:

        conn.row_factory = sqlite3.Row

        alerts = conn.execute("""
            SELECT *
            FROM security_alerts
            ORDER BY id DESC
        """).fetchall()

    return render_template(
        "security_alerts.html",
        alerts=alerts
    )
@app.route("/users")
@login_required
@admin_required
def manage_users():
    with sqlite3.connect(DATABASE) as conn:
        conn.row_factory = sqlite3.Row

        users = conn.execute("""
            SELECT id, username, role
            FROM users
            ORDER BY id ASC
        """).fetchall()

    return render_template("users.html", users=users)

@app.route("/update-role/<int:user_id>", methods=["POST"])
@login_required
@admin_required
def update_role(user_id):

    new_role = request.form.get("role")

    if new_role not in ["admin", "user"]:
        flash("Invalid role selected.")
        return redirect(url_for("manage_users"))

    with sqlite3.connect(DATABASE) as conn:
        conn.row_factory = sqlite3.Row

        target_user = conn.execute("""
            SELECT id, username, role
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

        if not target_user:
            flash("User not found.")
            return redirect(url_for("manage_users"))

        if target_user["username"] == "admin":
            flash("The primary administrator account is protected.")
            return redirect(url_for("manage_users"))

        if target_user["username"] == session["username"]:
            flash("You cannot change your own role.")
            return redirect(url_for("manage_users"))

        if target_user["role"] == "admin" and new_role == "user":
            admin_count = conn.execute("""
                SELECT COUNT(*) FROM users
                WHERE role = 'admin'
            """).fetchone()[0]

            if admin_count <= 1:
                flash("Cannot demote the last administrator.")
                return redirect(url_for("manage_users"))

        conn.execute("""
            UPDATE users
            SET role = ?
            WHERE id = ?
        """, (new_role, user_id))

    flash("User role updated successfully.")
    return redirect(url_for("manage_users"))

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with sqlite3.connect(DATABASE) as conn:

            conn.row_factory = sqlite3.Row

            user = conn.execute("""
                SELECT * FROM users
                WHERE username = ?
            """, (username,)).fetchone()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            session.clear()

            session["username"] = user["username"]
            session["role"] = user["role"]

            flash("Login successful!")

            return redirect(url_for("home"))

        flash("Invalid username or password.")

    return render_template("login.html")


@app.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out.")

    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Username and password are required.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))

        password_hash = generate_password_hash(password)

        try:

            with sqlite3.connect(DATABASE) as conn:

                conn.execute("""
                    INSERT INTO users (username, password_hash)
                    VALUES (?, ?)
                """, (username, password_hash))

            flash("Registration successful! Please log in.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:

            flash("Username already exists.")

    return render_template("register.html")

if __name__ == "__main__":

    init_db()

    app.run(debug=True)

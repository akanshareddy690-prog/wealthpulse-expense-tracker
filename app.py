import csv
import io
import json
import os
import re
import secrets
import smtplib
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps

from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from analytics import (
    EXPENSE_CATEGORIES,
    INCOME_CATEGORIES,
    PAYMENT_METHODS,
    analyze_financial_health,
    predict_category_budgets,
    predict_next_month_budget,
    suggest_category,
)
from database import get_connection, init_db

def _load_or_create_secret_key():
    env_key = os.environ.get("SECRET_KEY", "").strip()
    if env_key:
        return env_key
    key_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".secret_key")
    if os.path.exists(key_path):
        try:
            with open(key_path, "r", encoding="utf-8") as fh:
                saved = fh.read().strip()
                if saved:
                    return saved
        except OSError:
            pass
    generated = secrets.token_hex(32)
    try:
        with open(key_path, "w", encoding="utf-8") as fh:
            fh.write(generated)
    except OSError:
        pass
    return generated


app = Flask(__name__)
app.secret_key = _load_or_create_secret_key()
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "").lower() in ("1", "true", "yes")
    or "RENDER" in os.environ
    or "RAILWAY_ENVIRONMENT" in os.environ
)

# Create or migrate SQLite tables on startup.
init_db()

ALLOWED_CURRENCIES = ["₹", "$", "€", "£"]
SECURITY_QUESTIONS = [
    "What city were you born in?",
    "What was the name of your first school?",
    "What is the name of your first pet?",
    "What is your favorite childhood nickname?",
    "What is your mother's maiden name?",
]


def _google_oauth_config():
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    client_secret = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
    return client_id, client_secret


def _smtp_configured():
    return bool(
        os.environ.get("SMTP_HOST", "").strip()
        and os.environ.get("SMTP_USER", "").strip()
        and os.environ.get("SMTP_PASSWORD", "").strip()
    )


def _send_reset_email(to_email, user_name, code):
    host = os.environ.get("SMTP_HOST", "").strip()
    port = int(os.environ.get("SMTP_PORT", "587") or 587)
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "").strip()
    sender = os.environ.get("SMTP_FROM", user).strip() or user

    msg = EmailMessage()
    msg["Subject"] = "WealthPulse Password Reset Code"
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(
        f"Hi {user_name},\n\n"
        f"Your WealthPulse password reset code is: {code}\n"
        "This code expires in 15 minutes.\n\n"
        "If you did not request a password reset, you can safely ignore this email."
    )

    with smtplib.SMTP(host, port, timeout=10) as server:
        server.starttls()
        server.login(user, password)
        server.send_message(msg)


def _get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)
    return session["csrf_token"]


def _verify_csrf():
    expected = session.get("csrf_token")
    provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    return bool(expected and provided and secrets.compare_digest(expected, provided))


@app.template_filter("money")
def format_money(value, decimals=2):
    try:
        num = float(value or 0)
    except (ValueError, TypeError):
        num = 0.0
    return f"{num:,.{decimals}f}"


@app.context_processor
def inject_globals():
    client_id, client_secret = _google_oauth_config()
    return {
        "csrf_token": _get_csrf_token(),
        "user_name": session.get("user_name", "User"),
        "user_currency": session.get("user_currency", "₹"),
        "expense_categories": EXPENSE_CATEGORIES,
        "income_categories": INCOME_CATEGORIES,
        "payment_methods": PAYMENT_METHODS,
        "allowed_currencies": ALLOWED_CURRENCIES,
        "security_questions": SECURITY_QUESTIONS,
        "google_oauth_enabled": bool(client_id and client_secret),
        "today_iso": date.today().isoformat(),
    }


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access your personal finance workspace.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view


def valid_month(month_value):
    if not month_value or not re.fullmatch(r"\d{4}-\d{2}", month_value):
        return False
    try:
        datetime.strptime(month_value, "%Y-%m")
        return True
    except ValueError:
        return False


def _validate_transaction_fields(
    title, amount_text, category, transaction_type, transaction_date
):
    try:
        amount = float(amount_text)
    except (ValueError, TypeError):
        return None, "Please enter a valid numeric amount."

    if not title or not category or not transaction_date:
        return None, "Please fill in title, category, and date."
    if amount <= 0:
        return None, "Amount must be greater than zero."
    if transaction_type not in ("Income", "Expense"):
        return None, "Transaction type must be Income or Expense."
    try:
        datetime.strptime(transaction_date, "%Y-%m-%d")
    except ValueError:
        return None, "Please enter a valid date (YYYY-MM-DD)."

    return round(amount, 2), None


def _normalize_phone(raw):
    cleaned = re.sub(r"[^\d+]", "", (raw or "").strip())
    if not cleaned:
        return None
    if not re.fullmatch(r"\+?\d{7,15}", cleaned):
        return ""
    return cleaned


def _normalize_username(raw):
    cleaned = (raw or "").strip().lower()
    if not cleaned:
        return None
    if not re.fullmatch(r"[a-z0-9._-]{3,30}", cleaned):
        return ""
    return cleaned


def _generate_recovery_code():
    return f"WP-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"


def _start_user_session(user):
    csrf = _get_csrf_token()
    session.clear()
    session["csrf_token"] = csrf
    session["user_id"] = user["id"]
    session["user_name"] = user["name"]
    session["user_email"] = user["email"]
    session["user_currency"] = user["currency"] or "₹"


_RATE_LIMIT_ATTEMPTS = {}


def _client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "local"


def _is_rate_limited(bucket, key, limit=10, window_seconds=300):
    now = time.monotonic()
    cutoff = now - window_seconds
    attempts = [t for t in _RATE_LIMIT_ATTEMPTS.get((bucket, key), []) if t >= cutoff]
    _RATE_LIMIT_ATTEMPTS[(bucket, key)] = attempts
    return len(attempts) >= limit


def _record_failed_attempt(bucket, key, window_seconds=300):
    now = time.monotonic()
    cutoff = now - window_seconds
    attempts = [t for t in _RATE_LIMIT_ATTEMPTS.get((bucket, key), []) if t >= cutoff]
    attempts.append(now)
    _RATE_LIMIT_ATTEMPTS[(bucket, key)] = attempts


def _clear_rate_limit(bucket, key):
    _RATE_LIMIT_ATTEMPTS.pop((bucket, key), None)


def _find_user_by_identifier(conn, identifier):
    raw = (identifier or "").strip()
    if not raw:
        return None
    lowered = raw.lower()
    phone_norm = _normalize_phone(raw)
    if phone_norm:
        return conn.execute(
            """
            SELECT * FROM users
            WHERE email = ? OR username = ? OR phone = ?
            """,
            (lowered, lowered, phone_norm),
        ).fetchone()
    return conn.execute(
        """
        SELECT * FROM users
        WHERE email = ? OR username = ?
        """,
        (lowered, lowered),
    ).fetchone()


@app.route("/")
def index():
    if "user_id" not in session:
        return render_template("landing.html")
    month = request.args.get("month")
    if month:
        return redirect(url_for("dashboard", month=month))
    return redirect(url_for("dashboard"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":
        if not _verify_csrf():
            flash("Security check failed. Please try submitting again.", "error")
            return render_template("register.html")

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        username = _normalize_username(request.form.get("username", ""))
        phone = _normalize_phone(request.form.get("phone", ""))
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        currency = request.form.get("currency", "₹").strip()
        security_question = request.form.get("security_question", "").strip()
        security_answer = request.form.get("security_answer", "").strip().lower()

        if currency not in ALLOWED_CURRENCIES:
            currency = "₹"

        if not name or not email or not password or not confirm_password:
            flash("Please fill in your name, email, and password.", "error")
            return render_template("register.html")

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Please enter a valid email address.", "error")
            return render_template("register.html")

        if username == "":
            flash("Username must be 3-30 characters (letters, numbers, ., _, -).", "error")
            return render_template("register.html")

        if phone == "":
            flash("Phone number must contain 7-15 digits (optional + prefix).", "error")
            return render_template("register.html")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        if security_question not in SECURITY_QUESTIONS or len(security_answer) < 2:
            flash("Please select a security question and enter an answer (at least 2 characters) for password recovery.", "error")
            return render_template("register.html")

        recovery_code = _generate_recovery_code()

        conn = get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
            if cursor.fetchone():
                flash("An account with this email already exists.", "error")
                return render_template("register.html")

            if username:
                cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
                if cursor.fetchone():
                    flash("That username is already taken.", "error")
                    return render_template("register.html")

            if phone:
                cursor.execute("SELECT id FROM users WHERE phone = ?", (phone,))
                if cursor.fetchone():
                    flash("An account with this phone number already exists.", "error")
                    return render_template("register.html")

            cursor.execute(
                """
                INSERT INTO users (
                    name, email, username, phone, password_hash, currency,
                    security_question, security_answer_hash, recovery_code_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    email,
                    username,
                    phone,
                    generate_password_hash(password),
                    currency,
                    security_question,
                    generate_password_hash(security_answer),
                    generate_password_hash(recovery_code),
                ),
            )
            new_user_id = cursor.lastrowid

            # Preserve legacy unowned transactions for the first registered account.
            cursor.execute("SELECT COUNT(*) FROM users")
            user_count = cursor.fetchone()[0]
            if user_count == 1:
                cursor.execute(
                    "UPDATE transactions SET user_id = ? WHERE user_id IS NULL",
                    (new_user_id,),
                )

            conn.commit()
            flash(
                f"Account created! Save your backup recovery code: {recovery_code} (you can also use your security question if you forget your password).",
                "success",
            )
            return redirect(url_for("login"))
        finally:
            conn.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":
        if not _verify_csrf():
            flash("Security check failed. Please try logging in again.", "error")
            return render_template("login.html")

        client_key = _client_ip()
        if _is_rate_limited("login", client_key):
            flash("Too many failed login attempts. Please wait 5 minutes or reset your password.", "error")
            return render_template("login.html"), 429

        identifier = (
            request.form.get("identifier") or request.form.get("email") or ""
        ).strip()
        password = request.form.get("password", "")

        conn = get_connection()
        try:
            user = _find_user_by_identifier(conn, identifier)
        finally:
            conn.close()

        if user and str(user["password_hash"] or "").startswith("oauth:"):
            flash(
                "This account uses Google Sign-In. Click 'Continue with Google' or use Forgot Password to set a password.",
                "error",
            )
            return render_template("login.html")

        if user and check_password_hash(user["password_hash"], password):
            _clear_rate_limit("login", client_key)
            _start_user_session(user)
            return redirect(url_for("home"))

        _record_failed_attempt("login", client_key)
        flash("Incorrect email/phone/username or password.", "error")

    return render_template("login.html")


@app.route("/auth/google")
def google_login():
    client_id, client_secret = _google_oauth_config()
    if not client_id or not client_secret:
        flash(
            "Google Sign-In needs GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET set on the server. Use Email, Phone, or Username to log in.",
            "error",
        )
        return redirect(url_for("login"))

    state = secrets.token_urlsafe(24)
    session["google_oauth_state"] = state
    params = urllib.parse.urlencode(
        {
            "client_id": client_id,
            "redirect_uri": url_for("google_callback", _external=True),
            "response_type": "code",
            "scope": "openid email profile",
            "state": state,
            "prompt": "select_account",
        }
    )
    return redirect(f"https://accounts.google.com/o/oauth2/v2/auth?{params}")


@app.route("/auth/google/callback")
def google_callback():
    client_id, client_secret = _google_oauth_config()
    if not client_id or not client_secret:
        flash("Google Sign-In is not configured on this server.", "error")
        return redirect(url_for("login"))

    expected_state = session.pop("google_oauth_state", None)
    returned_state = request.args.get("state")
    code = request.args.get("code")
    if not expected_state or not returned_state or not secrets.compare_digest(expected_state, returned_state):
        flash("Google Sign-In session expired. Please try again.", "error")
        return redirect(url_for("login"))

    if not code:
        flash("Google Sign-In was cancelled.", "error")
        return redirect(url_for("login"))

    try:
        token_payload = urllib.parse.urlencode(
            {
                "code": code,
                "client_id": client_id,
                "client_secret": client_secret,
                "redirect_uri": url_for("google_callback", _external=True),
                "grant_type": "authorization_code",
            }
        ).encode("utf-8")
        token_req = urllib.request.Request(
            "https://oauth2.googleapis.com/token",
            data=token_payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(token_req, timeout=10) as resp:
            token_data = json.loads(resp.read().decode("utf-8"))

        access_token = token_data.get("access_token")
        if not access_token:
            raise ValueError("Missing access token")

        info_req = urllib.request.Request(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        with urllib.request.urlopen(info_req, timeout=10) as resp:
            userinfo = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, ValueError, KeyError, json.JSONDecodeError):
        flash("Could not complete Google Sign-In. Please try again.", "error")
        return redirect(url_for("login"))

    google_sub = str(userinfo.get("sub") or "").strip()
    email = str(userinfo.get("email") or "").strip().lower()
    name = str(userinfo.get("name") or email.split("@")[0] or "User").strip()[:100]
    if not google_sub or not email:
        flash("Google account did not return an email address.", "error")
        return redirect(url_for("login"))

    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT * FROM users WHERE google_sub = ? OR email = ?",
            (google_sub, email),
        ).fetchone()
        if user is None:
            recovery_code = _generate_recovery_code()
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO users (name, email, password_hash, currency, google_sub, recovery_code_hash)
                VALUES (?, ?, ?, '₹', ?, ?)
                """,
                (
                    name,
                    email,
                    f"oauth:{secrets.token_hex(24)}",
                    google_sub,
                    generate_password_hash(recovery_code),
                ),
            )
            new_id = cursor.lastrowid
            conn.commit()
            user = conn.execute("SELECT * FROM users WHERE id = ?", (new_id,)).fetchone()
            flash(f"Signed in with Google! Your backup recovery code is {recovery_code}.", "success")
        elif not user["google_sub"]:
            conn.execute(
                "UPDATE users SET google_sub = ? WHERE id = ?",
                (google_sub, user["id"]),
            )
            conn.commit()
            user = conn.execute("SELECT * FROM users WHERE id = ?", (user["id"],)).fetchone()
    finally:
        conn.close()

    _start_user_session(user)
    return redirect(url_for("home"))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":
        if not _verify_csrf():
            flash("Security check failed. Please try again.", "error")
            return render_template("forgot_password.html", account=None, identifier="")

        client_key = _client_ip()
        if _is_rate_limited("reset", client_key):
            flash("Too many reset attempts. Please wait 5 minutes and try again.", "error")
            return render_template("forgot_password.html", account=None, identifier=""), 429

        action = request.form.get("action", "lookup")
        identifier = request.form.get("identifier", "").strip()

        conn = get_connection()
        try:
            user = _find_user_by_identifier(conn, identifier)
            if user is None:
                _record_failed_attempt("reset", client_key)
                flash("No account found with that email, phone number, or username.", "error")
                return render_template("forgot_password.html", account=None, identifier=identifier)

            has_question = bool(user["security_question"] and user["security_answer_hash"])
            has_recovery = bool(user["recovery_code_hash"])
            email_enabled = _smtp_configured()
            if not has_question and not has_recovery and not email_enabled:
                flash(
                    "Password reset requires a security question, backup recovery code, or SMTP email configured on the server.",
                    "error",
                )
                return render_template("forgot_password.html", account=None, identifier=identifier)

            masked_email = user["email"]
            if "@" in masked_email:
                local_part, domain_part = masked_email.split("@", 1)
                masked_email = f"{local_part[:2]}***@{domain_part}"

            account_ctx = {
                "name": user["name"],
                "masked_email": masked_email,
                "security_question": user["security_question"] if has_question else None,
                "has_recovery_code": has_recovery,
                "email_enabled": email_enabled,
            }

            if action == "lookup":
                return render_template(
                    "forgot_password.html",
                    account=account_ctx,
                    identifier=identifier,
                )

            if action == "send_email_code":
                if not email_enabled:
                    flash("Email delivery is not configured on this server.", "error")
                    return render_template(
                        "forgot_password.html", account=account_ctx, identifier=identifier
                    )
                email_code = f"{secrets.randbelow(900000) + 100000}"
                expires_at = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
                try:
                    _send_reset_email(user["email"], user["name"], email_code)
                except Exception:
                    flash("Could not send the reset email right now. Please try your security question or recovery code.", "error")
                    return render_template(
                        "forgot_password.html", account=account_ctx, identifier=identifier
                    )
                conn.execute(
                    "UPDATE users SET reset_code_hash = ?, reset_code_expires = ? WHERE id = ?",
                    (generate_password_hash(email_code), expires_at, user["id"]),
                )
                conn.commit()
                flash(f"A 6-digit verification code has been sent to {masked_email}.", "success")
                return render_template(
                    "forgot_password.html", account=account_ctx, identifier=identifier
                )

            # action == "reset"
            security_answer = request.form.get("security_answer", "").strip().lower()
            recovery_code = request.form.get("recovery_code", "").strip().upper()
            email_code_input = request.form.get("email_code", "").strip()
            new_password = request.form.get("new_password", "")
            confirm_password = request.form.get("confirm_password", "")

            if len(new_password) < 8:
                flash("New password must be at least 8 characters long.", "error")
                return render_template(
                    "forgot_password.html", account=account_ctx, identifier=identifier
                )

            if new_password != confirm_password:
                flash("New passwords do not match.", "error")
                return render_template(
                    "forgot_password.html", account=account_ctx, identifier=identifier
                )

            verified_by_question = bool(
                has_question
                and security_answer
                and check_password_hash(user["security_answer_hash"], security_answer)
            )
            verified_by_code = bool(
                has_recovery
                and recovery_code
                and check_password_hash(user["recovery_code_hash"], recovery_code)
            )
            verified_by_email = False
            if email_code_input and user["reset_code_hash"] and user["reset_code_expires"]:
                try:
                    not_expired = datetime.now(timezone.utc) <= datetime.fromisoformat(user["reset_code_expires"])
                except ValueError:
                    not_expired = False
                if not_expired and check_password_hash(user["reset_code_hash"], email_code_input):
                    verified_by_email = True

            if not verified_by_question and not verified_by_code and not verified_by_email:
                _record_failed_attempt("reset", client_key)
                flash(
                    "Verification failed. Please check your security answer, email code, or backup recovery code.",
                    "error",
                )
                return render_template(
                    "forgot_password.html", account=account_ctx, identifier=identifier
                )

            _clear_rate_limit("reset", client_key)
            _clear_rate_limit("login", client_key)

            if verified_by_code:
                next_code = _generate_recovery_code()
                conn.execute(
                    """
                    UPDATE users
                    SET password_hash = ?, recovery_code_hash = ?, reset_code_hash = NULL, reset_code_expires = NULL
                    WHERE id = ?
                    """,
                    (generate_password_hash(new_password), generate_password_hash(next_code), user["id"]),
                )
                conn.commit()
                flash(
                    f"Password updated! Your new backup recovery code is: {next_code}. Please log in.",
                    "success",
                )
            else:
                conn.execute(
                    """
                    UPDATE users
                    SET password_hash = ?, reset_code_hash = NULL, reset_code_expires = NULL
                    WHERE id = ?
                    """,
                    (generate_password_hash(new_password), user["id"]),
                )
                conn.commit()
                flash("Password updated successfully! Please log in with your new password.", "success")

            return redirect(url_for("login"))
        finally:
            conn.close()

    return render_template("forgot_password.html", account=None, identifier="")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out safely.", "success")
    return redirect(url_for("login"))


@app.route("/home")
@login_required
def home():
    user_id = session["user_id"]
    current_month = date.today().strftime("%Y-%m")
    conn = get_connection()
    try:
        tx_count = conn.execute(
            "SELECT COUNT(*) FROM transactions WHERE user_id = ?", (user_id,)
        ).fetchone()[0]

        summary = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN transaction_type = 'Income' THEN amount ELSE 0 END), 0) AS income,
                COALESCE(SUM(CASE WHEN transaction_type = 'Expense' THEN amount ELSE 0 END), 0) AS expenses
            FROM transactions
            WHERE user_id = ? AND strftime('%Y-%m', "date") = ?
            """,
            (user_id, current_month),
        ).fetchone()

        due_bills_count = conn.execute(
            """
            SELECT COUNT(*) FROM recurring_bills
            WHERE user_id = ? AND is_active = 1
              AND (last_paid_month IS NULL OR last_paid_month != ?)
            """,
            (user_id, current_month),
        ).fetchone()[0]

        user_row = conn.execute(
            "SELECT currency, monthly_savings_goal FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    finally:
        conn.close()

    income = float(summary["income"] or 0)
    expenses = float(summary["expenses"] or 0)
    savings_goal = float(user_row["monthly_savings_goal"] or 0) if user_row else 0.0
    net_saved = max(0.0, income - expenses)
    savings_goal_pct = round((net_saved / savings_goal) * 100, 1) if savings_goal > 0 else 0.0

    return render_template(
        "home.html",
        tx_count=tx_count,
        current_month=current_month,
        month_income=income,
        month_expenses=expenses,
        month_balance=income - expenses,
        due_bills_count=due_bills_count,
        savings_goal=savings_goal,
        savings_goal_pct=savings_goal_pct,
    )


@app.route("/account")
@login_required
def account_page():
    user_id = session["user_id"]
    conn = get_connection()
    try:
        user = conn.execute(
            """
            SELECT id, name, email, username, phone, currency, monthly_savings_goal,
                   security_question, recovery_code_hash, password_hash, created_at
            FROM users WHERE id = ?
            """,
            (user_id,),
        ).fetchone()
    finally:
        conn.close()
    if user is None:
        return redirect(url_for("logout"))

    return render_template(
        "account.html",
        account=user,
        has_recovery_code=bool(user["recovery_code_hash"]),
        is_oauth_only=str(user["password_hash"] or "").startswith("oauth:"),
    )


@app.route("/account/security", methods=["POST"])
@login_required
def update_account_security():
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("account_page"))

    user_id = session["user_id"]
    action = request.form.get("action", "save_security")

    conn = get_connection()
    try:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None:
            return redirect(url_for("logout"))

        if action == "regenerate_code":
            new_code = _generate_recovery_code()
            conn.execute(
                "UPDATE users SET recovery_code_hash = ? WHERE id = ?",
                (generate_password_hash(new_code), user_id),
            )
            conn.commit()
            flash(f"New backup recovery code generated: {new_code} — save it somewhere safe!", "success")
            return redirect(url_for("account_page"))

        name = request.form.get("name", user["name"]).strip()[:100]
        currency = request.form.get("currency", user["currency"] or "₹").strip()
        if currency not in ALLOWED_CURRENCIES:
            currency = user["currency"] or "₹"
        try:
            savings_goal = max(0.0, float(request.form.get("monthly_savings_goal", user["monthly_savings_goal"] or 0) or 0))
        except ValueError:
            savings_goal = float(user["monthly_savings_goal"] or 0)

        username = _normalize_username(request.form.get("username", ""))
        phone = _normalize_phone(request.form.get("phone", ""))
        security_question = request.form.get("security_question", "").strip()
        security_answer = request.form.get("security_answer", "").strip().lower()
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name:
            flash("Full name cannot be empty.", "error")
            return redirect(url_for("account_page"))
        if username == "":
            flash("Username must be 3-30 characters (letters, numbers, ., _, -).", "error")
            return redirect(url_for("account_page"))
        if phone == "":
            flash("Phone number must contain 7-15 digits (optional + prefix).", "error")
            return redirect(url_for("account_page"))

        if username:
            conflict = conn.execute(
                "SELECT id FROM users WHERE username = ? AND id != ?",
                (username, user_id),
            ).fetchone()
            if conflict:
                flash("That username is already taken.", "error")
                return redirect(url_for("account_page"))

        if phone:
            conflict = conn.execute(
                "SELECT id FROM users WHERE phone = ? AND id != ?",
                (phone, user_id),
            ).fetchone()
            if conflict:
                flash("That phone number is already linked to another account.", "error")
                return redirect(url_for("account_page"))

        updates = ["name = ?", "currency = ?", "monthly_savings_goal = ?", "username = ?", "phone = ?"]
        params = [name, currency, savings_goal, username, phone]

        if security_question in SECURITY_QUESTIONS and len(security_answer) >= 2:
            updates.extend(["security_question = ?", "security_answer_hash = ?"])
            params.extend([security_question, generate_password_hash(security_answer)])
        elif security_answer and len(security_answer) < 2:
            flash("Security answer must be at least 2 characters.", "error")
            return redirect(url_for("account_page"))

        if new_password or confirm_password:
            if len(new_password) < 8:
                flash("New password must be at least 8 characters.", "error")
                return redirect(url_for("account_page"))
            if new_password != confirm_password:
                flash("New passwords do not match.", "error")
                return redirect(url_for("account_page"))
            updates.append("password_hash = ?")
            params.append(generate_password_hash(new_password))

        if not user["recovery_code_hash"]:
            first_code = _generate_recovery_code()
            updates.append("recovery_code_hash = ?")
            params.append(generate_password_hash(first_code))
            flash_msg = f"Account settings saved! Backup recovery code: {first_code}"
        else:
            flash_msg = "Account settings saved!"

        params.append(user_id)
        conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
        conn.commit()
        session["user_name"] = name
        session["user_currency"] = currency
        flash(flash_msg, "success")
    finally:
        conn.close()

    return redirect(url_for("account_page"))


@app.route("/account/delete", methods=["POST"])
@login_required
def delete_account():
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("account_page"))

    user_id = session["user_id"]
    confirm_text = request.form.get("confirm_delete", "").strip()
    password = request.form.get("password", "")

    if confirm_text != "DELETE":
        flash("Type DELETE in all caps to confirm account deletion.", "error")
        return redirect(url_for("account_page"))

    conn = get_connection()
    try:
        user = conn.execute("SELECT id, password_hash FROM users WHERE id = ?", (user_id,)).fetchone()
        if user is None:
            return redirect(url_for("logout"))

        is_oauth_only = str(user["password_hash"] or "").startswith("oauth:")
        if not is_oauth_only and not check_password_hash(user["password_hash"], password):
            flash("Incorrect password. Account was not deleted.", "error")
            return redirect(url_for("account_page"))

        conn.execute("DELETE FROM transactions WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM budgets WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM recurring_bills WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    finally:
        conn.close()

    session.clear()
    flash("Your account and data have been permanently deleted.", "success")
    return redirect(url_for("index"))


@app.route("/settings", methods=["POST"])
@login_required
def update_settings():
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("home"))

    currency = request.form.get("currency", "₹").strip()
    if currency not in ALLOWED_CURRENCIES:
        currency = "₹"

    goal_text = request.form.get("monthly_savings_goal", "0").strip()
    try:
        savings_goal = max(0.0, float(goal_text or 0))
    except ValueError:
        savings_goal = 0.0

    conn = get_connection()
    try:
        conn.execute(
            "UPDATE users SET currency = ?, monthly_savings_goal = ? WHERE id = ?",
            (currency, savings_goal, session["user_id"]),
        )
        conn.commit()
    finally:
        conn.close()

    session["user_currency"] = currency
    flash("Preferences updated!", "success")
    return redirect(request.referrer or url_for("home"))


@app.route("/dashboard")
@login_required
def dashboard():
    current_month = date.today().strftime("%Y-%m")
    selected_month = request.args.get("month", current_month)
    if not valid_month(selected_month):
        selected_month = current_month

    filter_type = request.args.get("type", "All")
    filter_category = request.args.get("category", "All")
    search_query = request.args.get("q", "").strip()

    user_id = session["user_id"]
    currency = session.get("user_currency", "₹")

    conn = get_connection()
    cursor = conn.cursor()
    try:
        # Filtered transaction list for the table
        sql = """
            SELECT * FROM transactions
            WHERE user_id = ? AND strftime('%Y-%m', "date") = ?
        """
        params = [user_id, selected_month]
        if filter_type in ("Income", "Expense"):
            sql += " AND transaction_type = ?"
            params.append(filter_type)
        if filter_category and filter_category != "All":
            sql += " AND category = ?"
            params.append(filter_category)
        if search_query:
            sql += " AND (LOWER(title) LIKE ? OR LOWER(COALESCE(note, '')) LIKE ?)"
            like_q = f"%{search_query.lower()}%"
            params.extend([like_q, like_q])
        sql += ' ORDER BY "date" DESC, id DESC'

        transactions = cursor.execute(sql, params).fetchall()

        # Monthly totals (unfiltered for accurate KPI & health score)
        totals = cursor.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN transaction_type = 'Income' THEN amount ELSE 0 END), 0) AS income,
                COALESCE(SUM(CASE WHEN transaction_type = 'Expense' THEN amount ELSE 0 END), 0) AS expenses
            FROM transactions
            WHERE user_id = ? AND strftime('%Y-%m', "date") = ?
            """,
            (user_id, selected_month),
        ).fetchone()
        total_income = float(totals["income"] or 0)
        total_expenses = float(totals["expenses"] or 0)
        balance = total_income - total_expenses

        # Category breakdown for Expense donut chart & budget comparison
        category_rows = cursor.execute(
            """
            SELECT category, SUM(amount) AS total
            FROM transactions
            WHERE user_id = ? AND transaction_type = 'Expense'
              AND strftime('%Y-%m', "date") = ?
            GROUP BY category ORDER BY total DESC
            """,
            (user_id, selected_month),
        ).fetchall()
        category_labels = [row["category"] for row in category_rows]
        category_values = [float(row["total"]) for row in category_rows]
        category_totals = {
            row["category"]: float(row["total"]) for row in category_rows
        }

        # All monthly series for charts and forecasting
        monthly_rows = cursor.execute(
            """
            SELECT strftime('%Y-%m', "date") AS month,
                   SUM(CASE WHEN transaction_type = 'Income' THEN amount ELSE 0 END) AS income,
                   SUM(CASE WHEN transaction_type = 'Expense' THEN amount ELSE 0 END) AS expenses
            FROM transactions
            WHERE user_id = ?
            GROUP BY strftime('%Y-%m', "date")
            ORDER BY month ASC
            """,
            (user_id,),
        ).fetchall()
        monthly_labels = [row["month"] for row in monthly_rows]
        monthly_income_values = [float(row["income"] or 0) for row in monthly_rows]
        monthly_expense_values = [float(row["expenses"] or 0) for row in monthly_rows]

        # Available months for selector
        avail_rows = cursor.execute(
            """
            SELECT DISTINCT strftime('%Y-%m', "date") AS month
            FROM transactions
            WHERE user_id = ? AND "date" IS NOT NULL
            ORDER BY month DESC
            """,
            (user_id,),
        ).fetchall()
        available_months = [row["month"] for row in avail_rows if row["month"]]
        if current_month not in available_months:
            available_months.insert(0, current_month)
        if selected_month not in available_months:
            available_months.insert(0, selected_month)

        # User budgets for selected month
        budget_rows = cursor.execute(
            """
            SELECT category, limit_amount FROM budgets
            WHERE user_id = ? AND month = ?
            """,
            (user_id, selected_month),
        ).fetchall()
        budget_map = {
            row["category"]: float(row["limit_amount"]) for row in budget_rows
        }
        overall_budget = budget_map.get("__OVERALL__", 0.0)

        category_budgets = []
        for cat, limit_amt in budget_map.items():
            if cat == "__OVERALL__":
                continue
            spent = category_totals.get(cat, 0.0)
            pct = round((spent / limit_amt) * 100, 1) if limit_amt > 0 else 0.0
            status = "over" if pct > 100 else ("warn" if pct >= 80 else "ok")
            category_budgets.append(
                {
                    "category": cat,
                    "limit": limit_amt,
                    "spent": spent,
                    "pct": pct,
                    "bar_pct": min(100.0, pct),
                    "status": status,
                }
            )
        category_budgets.sort(key=lambda b: b["pct"], reverse=True)

        # Unpaid active recurring bills for selected month
        due_bills = cursor.execute(
            """
            SELECT * FROM recurring_bills
            WHERE user_id = ? AND is_active = 1
              AND (last_paid_month IS NULL OR last_paid_month != ?)
            ORDER BY due_day ASC
            """,
            (user_id, selected_month),
        ).fetchall()

        user_row = cursor.execute(
            "SELECT monthly_savings_goal FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    finally:
        conn.close()

    savings_goal = float(user_row["monthly_savings_goal"] or 0) if user_row else 0.0

    expense_series = [
        (row["month"], float(row["expenses"] or 0))
        for row in monthly_rows
        if float(row["expenses"] or 0) > 0
    ]
    prediction = predict_next_month_budget(expense_series)
    health = analyze_financial_health(
        total_income=total_income,
        total_expenses=total_expenses,
        category_totals=category_totals,
        overall_budget=overall_budget,
        currency=currency,
    )

    overall_pct = (
        round((total_expenses / overall_budget) * 100, 1)
        if overall_budget > 0
        else 0.0
    )
    savings_goal_pct = (
        round((health["savings_total"] / savings_goal) * 100, 1)
        if savings_goal > 0
        else 0.0
    )

    return render_template(
        "index.html",
        transactions=transactions,
        total_income=total_income,
        total_expenses=total_expenses,
        balance=balance,
        selected_month=selected_month,
        current_month=current_month,
        available_months=available_months,
        filter_type=filter_type,
        filter_category=filter_category,
        search_query=search_query,
        category_labels=category_labels,
        category_values=category_values,
        monthly_labels=monthly_labels,
        monthly_income_values=monthly_income_values,
        monthly_expense_values=monthly_expense_values,
        predicted_expense=prediction["recommended"],
        prediction=prediction,
        health=health,
        overall_budget=overall_budget,
        overall_pct=overall_pct,
        category_budgets=category_budgets,
        due_bills=due_bills,
        savings_goal=savings_goal,
        savings_goal_pct=savings_goal_pct,
    )


@app.route("/add", methods=["POST"])
@login_required
def add():
    if not _verify_csrf():
        flash("Security check failed. Please try again.", "error")
        return redirect(url_for("dashboard"))

    title = request.form.get("title", "").strip()
    amount_text = request.form.get("amount", "").strip()
    category = request.form.get("category", "").strip()
    transaction_type = request.form.get("transaction_type", "").strip()
    transaction_date = request.form.get("date", "").strip()
    payment_method = request.form.get("payment_method", "UPI").strip() or "UPI"
    note = request.form.get("note", "").strip()

    amount, err = _validate_transaction_fields(
        title, amount_text, category, transaction_type, transaction_date
    )
    if err:
        flash(err, "error")
        return redirect(url_for("dashboard"))

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO transactions
            (user_id, title, amount, category, transaction_type, "date", note, payment_method)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session["user_id"],
                title,
                amount,
                category,
                transaction_type,
                transaction_date,
                note,
                payment_method,
            ),
        )
        conn.commit()
        flash("Transaction recorded successfully!", "success")
    finally:
        conn.close()

    return redirect(url_for("dashboard", month=transaction_date[:7]))


@app.route("/edit/<int:transaction_id>", methods=["GET", "POST"])
@login_required
def edit(transaction_id):
    conn = get_connection()
    cursor = conn.cursor()
    user_id = session["user_id"]

    try:
        if request.method == "POST":
            if not _verify_csrf():
                flash("Security check failed.", "error")
                return redirect(url_for("edit", transaction_id=transaction_id))

            title = request.form.get("title", "").strip()
            amount_text = request.form.get("amount", "").strip()
            category = request.form.get("category", "").strip()
            transaction_type = request.form.get("transaction_type", "").strip()
            transaction_date = request.form.get("date", "").strip()
            payment_method = request.form.get("payment_method", "UPI").strip() or "UPI"
            note = request.form.get("note", "").strip()

            amount, err = _validate_transaction_fields(
                title, amount_text, category, transaction_type, transaction_date
            )
            if err:
                flash(err, "error")
                return redirect(url_for("edit", transaction_id=transaction_id))

            cursor.execute(
                """
                UPDATE transactions
                SET title = ?, amount = ?, category = ?, transaction_type = ?,
                    "date" = ?, note = ?, payment_method = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    title,
                    amount,
                    category,
                    transaction_type,
                    transaction_date,
                    note,
                    payment_method,
                    transaction_id,
                    user_id,
                ),
            )
            if cursor.rowcount == 0:
                flash("Transaction not found.", "error")
                return redirect(url_for("dashboard"))
            conn.commit()
            flash("Transaction updated successfully!", "success")
            return redirect(url_for("dashboard", month=transaction_date[:7]))

        transaction = cursor.execute(
            "SELECT * FROM transactions WHERE id = ? AND user_id = ?",
            (transaction_id, user_id),
        ).fetchone()
        if transaction is None:
            flash("Transaction not found.", "error")
            return redirect(url_for("dashboard"))
        return render_template("edit.html", transaction=transaction)
    finally:
        conn.close()


@app.route("/delete/<int:transaction_id>", methods=["POST"])
@login_required
def delete(transaction_id):
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("dashboard"))

    conn = get_connection()
    try:
        cursor = conn.cursor()
        row = cursor.execute(
            'SELECT "date" FROM transactions WHERE id = ? AND user_id = ?',
            (transaction_id, session["user_id"]),
        ).fetchone()
        if row is None:
            flash("Transaction not found.", "error")
            return redirect(url_for("dashboard"))

        cursor.execute(
            "DELETE FROM transactions WHERE id = ? AND user_id = ?",
            (transaction_id, session["user_id"]),
        )
        conn.commit()
        flash("Transaction deleted.", "success")
        if row["date"]:
            return redirect(url_for("dashboard", month=row["date"][:7]))
    finally:
        conn.close()
    return redirect(url_for("dashboard"))


@app.route("/budgets")
@login_required
def budgets_page():
    current_month = date.today().strftime("%Y-%m")
    selected_month = request.args.get("month", current_month)
    if not valid_month(selected_month):
        selected_month = current_month

    user_id = session["user_id"]
    conn = get_connection()
    try:
        budget_rows = conn.execute(
            """
            SELECT id, category, limit_amount FROM budgets
            WHERE user_id = ? AND month = ?
            ORDER BY CASE WHEN category = '__OVERALL__' THEN 0 ELSE 1 END, category
            """,
            (user_id, selected_month),
        ).fetchall()

        spent_rows = conn.execute(
            """
            SELECT category, COALESCE(SUM(amount), 0) AS total
            FROM transactions
            WHERE user_id = ? AND transaction_type = 'Expense'
              AND strftime('%Y-%m', "date") = ?
            GROUP BY category
            """,
            (user_id, selected_month),
        ).fetchall()
        spent_map = {r["category"]: float(r["total"]) for r in spent_rows}
        total_spent = sum(spent_map.values())

        bills = conn.execute(
            """
            SELECT * FROM recurring_bills
            WHERE user_id = ? AND is_active = 1
            ORDER BY due_day ASC
            """,
            (user_id,),
        ).fetchall()
    finally:
        conn.close()

    overall_budget = 0.0
    overall_budget_id = None
    category_budgets = []
    for row in budget_rows:
        if row["category"] == "__OVERALL__":
            overall_budget = float(row["limit_amount"])
            overall_budget_id = row["id"]
        else:
            spent = spent_map.get(row["category"], 0.0)
            limit_val = float(row["limit_amount"])
            pct = round((spent / limit_val) * 100, 1) if limit_val > 0 else 0.0
            category_budgets.append(
                {
                    "id": row["id"],
                    "category": row["category"],
                    "limit": limit_val,
                    "spent": spent,
                    "pct": pct,
                    "bar_pct": min(100.0, pct),
                    "status": "over" if pct > 100 else ("warn" if pct >= 80 else "ok"),
                }
            )

    total_bills_amount = sum(float(b["amount"] or 0) for b in bills)
    due_bills_amount = sum(
        float(b["amount"] or 0) for b in bills if b["last_paid_month"] != selected_month
    )

    return render_template(
        "budgets.html",
        selected_month=selected_month,
        overall_budget=overall_budget,
        overall_budget_id=overall_budget_id,
        total_spent=total_spent,
        category_budgets=category_budgets,
        bills=bills,
        total_bills_amount=total_bills_amount,
        due_bills_amount=due_bills_amount,
    )


@app.route("/budgets/save", methods=["POST"])
@login_required
def save_budget():
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("budgets_page"))

    month = request.form.get("month", date.today().strftime("%Y-%m")).strip()
    if not valid_month(month):
        month = date.today().strftime("%Y-%m")

    category = request.form.get("category", "__OVERALL__").strip()
    limit_text = request.form.get("limit_amount", "").strip()
    try:
        limit_amount = float(limit_text)
    except (ValueError, TypeError):
        flash("Please enter a valid budget amount.", "error")
        return redirect(url_for("budgets_page", month=month))

    if limit_amount <= 0:
        flash("Budget limit must be greater than zero.", "error")
        return redirect(url_for("budgets_page", month=month))

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO budgets (user_id, month, category, limit_amount)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(user_id, month, category)
            DO UPDATE SET limit_amount = excluded.limit_amount
            """,
            (session["user_id"], month, category, round(limit_amount, 2)),
        )
        conn.commit()
    finally:
        conn.close()

    label = "Monthly Overall Budget" if category == "__OVERALL__" else f"{category} Budget"
    flash(f"{label} saved for {month}!", "success")
    return redirect(url_for("budgets_page", month=month))


@app.route("/budgets/delete/<int:budget_id>", methods=["POST"])
@login_required
def delete_budget(budget_id):
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("budgets_page"))

    month = request.form.get("month", date.today().strftime("%Y-%m"))
    conn = get_connection()
    try:
        conn.execute(
            "DELETE FROM budgets WHERE id = ? AND user_id = ?",
            (budget_id, session["user_id"]),
        )
        conn.commit()
    finally:
        conn.close()
    flash("Budget removed.", "success")
    return redirect(url_for("budgets_page", month=month))


@app.route("/bills/add", methods=["POST"])
@login_required
def add_bill():
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("budgets_page"))

    title = request.form.get("title", "").strip()
    amount_text = request.form.get("amount", "").strip()
    category = request.form.get("category", "Utilities & Bills").strip()
    due_day_text = request.form.get("due_day", "1").strip()
    month = request.form.get("month", date.today().strftime("%Y-%m"))

    try:
        amount = float(amount_text)
        due_day = int(due_day_text)
    except (ValueError, TypeError):
        flash("Please enter a valid bill amount and due day (1-31).", "error")
        return redirect(url_for("budgets_page", month=month))

    if not title or amount <= 0 or not (1 <= due_day <= 31):
        flash("Please enter a bill name, positive amount, and day between 1 and 31.", "error")
        return redirect(url_for("budgets_page", month=month))

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO recurring_bills (user_id, title, amount, category, due_day)
            VALUES (?, ?, ?, ?, ?)
            """,
            (session["user_id"], title, round(amount, 2), category, due_day),
        )
        conn.commit()
    finally:
        conn.close()

    flash(f"Bill reminder '{title}' added!", "success")
    return redirect(url_for("budgets_page", month=month))


@app.route("/bills/pay/<int:bill_id>", methods=["POST"])
@login_required
def pay_bill(bill_id):
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("dashboard"))

    month = request.form.get("month", date.today().strftime("%Y-%m")).strip()
    if not valid_month(month):
        month = date.today().strftime("%Y-%m")

    user_id = session["user_id"]
    conn = get_connection()
    try:
        bill = conn.execute(
            "SELECT * FROM recurring_bills WHERE id = ? AND user_id = ?",
            (bill_id, user_id),
        ).fetchone()
        if bill is None:
            flash("Bill reminder not found.", "error")
            return redirect(url_for("budgets_page", month=month))

        day = min(int(bill["due_day"]), 28)
        pay_date = f"{month}-{day:02d}"
        conn.execute(
            """
            INSERT INTO transactions
            (user_id, title, amount, category, transaction_type, "date", note, payment_method)
            VALUES (?, ?, ?, ?, 'Expense', ?, 'Paid via Smart Bill Reminder', 'UPI')
            """,
            (user_id, bill["title"], bill["amount"], bill["category"], pay_date),
        )
        conn.execute(
            "UPDATE recurring_bills SET last_paid_month = ? WHERE id = ? AND user_id = ?",
            (month, bill_id, user_id),
        )
        conn.commit()
    finally:
        conn.close()

    flash(f"Logged '{bill['title']}' as paid for {month}!", "success")
    return redirect(request.referrer or url_for("dashboard", month=month))


@app.route("/bills/delete/<int:bill_id>", methods=["POST"])
@login_required
def delete_bill(bill_id):
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("budgets_page"))

    month = request.form.get("month", date.today().strftime("%Y-%m"))
    conn = get_connection()
    try:
        conn.execute(
            "DELETE FROM recurring_bills WHERE id = ? AND user_id = ?",
            (bill_id, session["user_id"]),
        )
        conn.commit()
    finally:
        conn.close()
    flash("Bill reminder deleted.", "success")
    return redirect(url_for("budgets_page", month=month))


@app.route("/insights")
@login_required
def insights():
    current_month = date.today().strftime("%Y-%m")
    selected_month = request.args.get("month", current_month)
    if not valid_month(selected_month):
        selected_month = current_month

    user_id = session["user_id"]
    currency = session.get("user_currency", "₹")

    conn = get_connection()
    try:
        monthly_rows = conn.execute(
            """
            SELECT strftime('%Y-%m', "date") AS month,
                   SUM(CASE WHEN transaction_type = 'Income' THEN amount ELSE 0 END) AS income,
                   SUM(CASE WHEN transaction_type = 'Expense' THEN amount ELSE 0 END) AS expenses
            FROM transactions
            WHERE user_id = ?
            GROUP BY strftime('%Y-%m', "date")
            ORDER BY month ASC
            """,
            (user_id,),
        ).fetchall()

        cat_month_rows = conn.execute(
            """
            SELECT category, strftime('%Y-%m', "date") AS month, SUM(amount) AS total
            FROM transactions
            WHERE user_id = ? AND transaction_type = 'Expense'
            GROUP BY category, strftime('%Y-%m', "date")
            ORDER BY category ASC, month ASC
            """,
            (user_id,),
        ).fetchall()

        month_totals = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN transaction_type = 'Income' THEN amount ELSE 0 END), 0) AS income,
                COALESCE(SUM(CASE WHEN transaction_type = 'Expense' THEN amount ELSE 0 END), 0) AS expenses
            FROM transactions
            WHERE user_id = ? AND strftime('%Y-%m', "date") = ?
            """,
            (user_id, selected_month),
        ).fetchone()

        month_cats = conn.execute(
            """
            SELECT category, SUM(amount) AS total
            FROM transactions
            WHERE user_id = ? AND transaction_type = 'Expense'
              AND strftime('%Y-%m', "date") = ?
            GROUP BY category
            """,
            (user_id, selected_month),
        ).fetchall()

        overall_row = conn.execute(
            """
            SELECT limit_amount FROM budgets
            WHERE user_id = ? AND month = ? AND category = '__OVERALL__'
            """,
            (user_id, selected_month),
        ).fetchone()
    finally:
        conn.close()

    expense_series = [
        (row["month"], float(row["expenses"] or 0))
        for row in monthly_rows
        if float(row["expenses"] or 0) > 0
    ]
    prediction = predict_next_month_budget(expense_series)
    category_predictions = predict_category_budgets(cat_month_rows)

    category_totals = {r["category"]: float(r["total"]) for r in month_cats}
    overall_budget = float(overall_row["limit_amount"]) if overall_row else 0.0
    health = analyze_financial_health(
        total_income=float(month_totals["income"] or 0),
        total_expenses=float(month_totals["expenses"] or 0),
        category_totals=category_totals,
        overall_budget=overall_budget,
        currency=currency,
    )

    return render_template(
        "insights.html",
        selected_month=selected_month,
        current_month=current_month,
        monthly_labels=[r["month"] for r in monthly_rows],
        monthly_expenses=[float(r["expenses"] or 0) for r in monthly_rows],
        monthly_incomes=[float(r["income"] or 0) for r in monthly_rows],
        prediction=prediction,
        category_predictions=category_predictions,
        health=health,
    )


@app.route("/insights/apply-budgets", methods=["POST"])
@login_required
def apply_predicted_budgets():
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("insights"))

    target_month = date.today().strftime("%Y-%m")
    user_id = session["user_id"]

    conn = get_connection()
    try:
        monthly_rows = conn.execute(
            """
            SELECT strftime('%Y-%m', "date") AS month,
                   SUM(amount) AS expenses
            FROM transactions
            WHERE user_id = ? AND transaction_type = 'Expense'
            GROUP BY strftime('%Y-%m', "date")
            ORDER BY month ASC
            """,
            (user_id,),
        ).fetchall()
        cat_month_rows = conn.execute(
            """
            SELECT category, strftime('%Y-%m', "date") AS month, SUM(amount) AS total
            FROM transactions
            WHERE user_id = ? AND transaction_type = 'Expense'
            GROUP BY category, strftime('%Y-%m', "date")
            ORDER BY category ASC, month ASC
            """,
            (user_id,),
        ).fetchall()

        prediction = predict_next_month_budget(
            [(r["month"], float(r["expenses"] or 0)) for r in monthly_rows]
        )
        cat_preds = predict_category_budgets(cat_month_rows)

        if prediction["recommended"] <= 0 and not cat_preds:
            flash("Add at least one expense transaction before applying suggested budgets.", "error")
            return redirect(url_for("insights"))

        if prediction["recommended"] > 0:
            conn.execute(
                """
                INSERT INTO budgets (user_id, month, category, limit_amount)
                VALUES (?, ?, '__OVERALL__', ?)
                ON CONFLICT(user_id, month, category)
                DO UPDATE SET limit_amount = excluded.limit_amount
                """,
                (user_id, target_month, round(prediction["recommended"], 2)),
            )

        for item in cat_preds:
            if item["predicted_amount"] > 0:
                conn.execute(
                    """
                    INSERT INTO budgets (user_id, month, category, limit_amount)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(user_id, month, category)
                    DO UPDATE SET limit_amount = excluded.limit_amount
                    """,
                    (user_id, target_month, item["category"], item["predicted_amount"]),
                )
        conn.commit()
    finally:
        conn.close()

    flash(f"Suggested budgets applied for {target_month}!", "success")
    return redirect(url_for("budgets_page", month=target_month))


@app.route("/import-csv", methods=["POST"])
@login_required
def import_csv():
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("budgets_page"))

    uploaded = request.files.get("csv_file")
    if not uploaded or not uploaded.filename:
        flash("Please select a CSV file to upload.", "error")
        return redirect(url_for("budgets_page"))

    try:
        raw_text = uploaded.read().decode("utf-8-sig")
    except UnicodeDecodeError:
        flash("Could not read CSV file. Please save it as UTF-8 CSV.", "error")
        return redirect(url_for("budgets_page"))

    reader = csv.DictReader(io.StringIO(raw_text))
    if not reader.fieldnames:
        flash("The uploaded CSV appears empty.", "error")
        return redirect(url_for("budgets_page"))

    inserted = 0
    skipped = 0
    user_id = session["user_id"]

    conn = get_connection()
    try:
        for row in reader:
            norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
            title = norm.get("title") or norm.get("description") or ""
            amount_text = norm.get("amount", "")
            tx_type = norm.get("transaction_type") or norm.get("type") or "Expense"
            tx_type = "Income" if tx_type.lower() == "income" else "Expense"
            tx_date = norm.get("date") or date.today().isoformat()
            category = norm.get("category", "")
            if not category:
                category = suggest_category(title, tx_type)["category"] or "Other"
            payment_method = norm.get("payment_method") or "UPI"
            note = norm.get("note") or "Imported via CSV"

            amount, err = _validate_transaction_fields(
                title, amount_text, category, tx_type, tx_date
            )
            if err:
                skipped += 1
                continue

            conn.execute(
                """
                INSERT INTO transactions
                (user_id, title, amount, category, transaction_type, "date", note, payment_method)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, title, amount, category, tx_type, tx_date, note, payment_method),
            )
            inserted += 1
        conn.commit()
    finally:
        conn.close()

    flash(
        f"CSV import complete: {inserted} transactions imported, {skipped} rows skipped.",
        "success" if inserted > 0 else "error",
    )
    return redirect(url_for("dashboard"))


@app.route("/download-sample-csv")
@login_required
def download_sample_csv():
    today = date.today().isoformat()
    sample = (
        "date,title,amount,category,transaction_type,payment_method,note\n"
        f"{today},Monthly Stipend,15000,Salary,Income,Net Banking,Sample income\n"
        f"{today},Fresh Groceries,1250,Groceries,Expense,UPI,Weekly vegetables\n"
        f"{today},Metro Card Top-up,400,Transportation,Expense,UPI,Daily commute\n"
    )
    return Response(
        sample,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sample_transactions.csv"},
    )


@app.route("/export-csv")
@login_required
def export_csv():
    month = request.args.get("month", "").strip()
    user_id = session["user_id"]

    conn = get_connection()
    try:
        if month and valid_month(month):
            rows = conn.execute(
                """
                SELECT "date", title, amount, category, transaction_type, payment_method, note
                FROM transactions
                WHERE user_id = ? AND strftime('%Y-%m', "date") = ?
                ORDER BY "date" DESC, id DESC
                """,
                (user_id, month),
            ).fetchall()
            filename = f"expenses_{month}.csv"
        else:
            rows = conn.execute(
                """
                SELECT "date", title, amount, category, transaction_type, payment_method, note
                FROM transactions
                WHERE user_id = ?
                ORDER BY "date" DESC, id DESC
                """,
                (user_id,),
            ).fetchall()
            filename = "expenses_all.csv"
    finally:
        conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        ["date", "title", "amount", "category", "transaction_type", "payment_method", "note"]
    )
    for row in rows:
        writer.writerow(
            [
                row["date"],
                row["title"],
                row["amount"],
                row["category"],
                row["transaction_type"],
                row["payment_method"] or "",
                row["note"] or "",
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/suggest-category")
@login_required
def api_suggest_category():
    title = request.args.get("title", "")
    tx_type = request.args.get("type", "Expense")
    return jsonify(suggest_category(title, tx_type))


@app.route("/api/sync-offline", methods=["POST"])
@login_required
def api_sync_offline():
    if not _verify_csrf():
        return jsonify({"error": "Invalid CSRF token"}), 403

    payload = request.get_json(silent=True) or {}
    items = payload.get("transactions", [])
    if not isinstance(items, list):
        return jsonify({"error": "Invalid payload"}), 400

    synced = 0
    user_id = session["user_id"]
    conn = get_connection()
    try:
        for item in items:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title", "")).strip()
            amount_text = str(item.get("amount", ""))
            category = str(item.get("category", "Other")).strip()
            tx_type = str(item.get("transaction_type", "Expense")).strip()
            tx_date = str(item.get("date", date.today().isoformat())).strip()
            pm = str(item.get("payment_method", "UPI")).strip() or "UPI"
            note = str(item.get("note", "")).strip()

            amount, err = _validate_transaction_fields(
                title, amount_text, category, tx_type, tx_date
            )
            if err:
                continue

            conn.execute(
                """
                INSERT INTO transactions
                (user_id, title, amount, category, transaction_type, "date", note, payment_method)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, title, amount, category, tx_type, tx_date, note, pm),
            )
            synced += 1
        conn.commit()
    finally:
        conn.close()

    return jsonify({"synced": synced})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "1") == "1"
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    app.run(host=host, port=port, debug=debug_mode)

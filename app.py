import csv
import io
import os
import re
import secrets
from datetime import date, datetime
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

app = Flask(__name__)
app.secret_key = os.environ.get(
    "SECRET_KEY", "dev-secret-key-change-before-production-2026"
)

# Create or migrate SQLite tables on startup.
init_db()

ALLOWED_CURRENCIES = ["₹", "$", "€", "£"]


def _get_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(24)
    return session["csrf_token"]


def _verify_csrf():
    expected = session.get("csrf_token")
    provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    return bool(expected and provided and secrets.compare_digest(expected, provided))


@app.context_processor
def inject_globals():
    return {
        "csrf_token": _get_csrf_token(),
        "user_name": session.get("user_name", "User"),
        "user_currency": session.get("user_currency", "₹"),
        "expense_categories": EXPENSE_CATEGORIES,
        "income_categories": INCOME_CATEGORIES,
        "payment_methods": PAYMENT_METHODS,
        "allowed_currencies": ALLOWED_CURRENCIES,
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


def _shift_month(ref_date, months_back):
    """Return (year, month) shifted backward by `months_back` months."""
    year = ref_date.year
    month = ref_date.month - months_back
    while month <= 0:
        month += 12
        year -= 1
    return year, month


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


@app.route("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("login"))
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
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        currency = request.form.get("currency", "₹").strip()
        if currency not in ALLOWED_CURRENCIES:
            currency = "₹"

        if not name or not email or not password or not confirm_password:
            flash("Please fill in every field.", "error")
            return render_template("register.html")

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Please enter a valid email address.", "error")
            return render_template("register.html")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html")

        conn = get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM users WHERE email = ?", (email,))
            if cursor.fetchone():
                flash("An account with this email already exists.", "error")
                return render_template("register.html")

            cursor.execute(
                """
                INSERT INTO users (name, email, password_hash, currency)
                VALUES (?, ?, ?, ?)
                """,
                (name, email, generate_password_hash(password), currency),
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
            flash("Account created successfully! Please log in.", "success")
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

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        conn = get_connection()
        try:
            user = conn.execute(
                """
                SELECT id, name, email, password_hash, currency, monthly_savings_goal
                FROM users WHERE email = ?
                """,
                (email,),
            ).fetchone()
        finally:
            conn.close()

        if user and check_password_hash(user["password_hash"], password):
            csrf = _get_csrf_token()
            session.clear()
            session["csrf_token"] = csrf
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_email"] = user["email"]
            session["user_currency"] = user["currency"] or "₹"
            return redirect(url_for("home"))

        flash("Incorrect email or password.", "error")

    return render_template("login.html")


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
    return render_template(
        "home.html",
        tx_count=tx_count,
        current_month=current_month,
        month_income=income,
        month_expenses=expenses,
        month_balance=income - expenses,
        due_bills_count=due_bills_count,
        savings_goal=float(user_row["monthly_savings_goal"] or 0) if user_row else 0.0,
    )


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
    finally:
        conn.close()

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
    category_budgets = []
    for row in budget_rows:
        if row["category"] == "__OVERALL__":
            overall_budget = float(row["limit_amount"])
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

    return render_template(
        "budgets.html",
        selected_month=selected_month,
        overall_budget=overall_budget,
        total_spent=total_spent,
        category_budgets=category_budgets,
        bills=bills,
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

    flash(f"Applied AI-predicted budgets to {target_month}!", "success")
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
            tx_date = norm.get("date", date.today().isoformat())
            category = norm.get("category", "")
            if not category:
                category = suggest_category(title, tx_type)["category"] or "Other"
            payment_method = norm.get("payment_method") or "UPI"
            note = norm.get("note", "Imported via CSV")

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


@app.route("/demo-data", methods=["POST"])
@login_required
def load_demo_data():
    if not _verify_csrf():
        flash("Security check failed.", "error")
        return redirect(url_for("home"))

    user_id = session["user_id"]
    today = date.today()
    current_month = today.strftime("%Y-%m")

    # 6-month realistic dataset relative to today so charts & predictions immediately work
    monthly_templates = [
        # (months_back, income_amt, rent, groceries, dining, transport, utilities, shopping, savings)
        (5, 32000, 8500, 3800, 2100, 1400, 1600, 1800, 4000),
        (4, 32000, 8500, 4100, 2400, 1550, 1650, 2200, 4000),
        (3, 35000, 8500, 3950, 2900, 1600, 1700, 3100, 4500),
        (2, 35000, 8500, 4300, 2600, 1700, 1750, 2500, 5000),
        (1, 36000, 8500, 4450, 3100, 1850, 1800, 2900, 5000),
        (0, 36000, 8500, 3600, 2250, 1450, 1750, 1950, 5500),
    ]

    conn = get_connection()
    try:
        for (
            m_back,
            inc,
            rent,
            groc,
            dine,
            trans,
            util,
            shop,
            sav,
        ) in monthly_templates:
            yr, mo = _shift_month(today, m_back)
            ym = f"{yr:04d}-{mo:02d}"
            rows = [
                ("Monthly Salary", inc, "Salary", "Income", f"{ym}-01", "Net Banking", "Primary monthly income"),
                ("House / Hostel Rent", rent, "Housing & Rent", "Expense", f"{ym}-03", "Net Banking", "Monthly rent"),
                ("Supermarket Groceries", groc, "Groceries", "Expense", f"{ym}-07", "UPI", "Monthly essentials"),
                ("Electricity & Wi-Fi Bill", util, "Utilities & Bills", "Expense", f"{ym}-10", "UPI", "Utility payments"),
                ("Metro & Cab Commute", trans, "Transportation", "Expense", f"{ym}-12", "UPI", "Daily travel"),
                ("Cafe & Dining Out", dine, "Food & Dining", "Expense", f"{ym}-15", "Debit / Credit Card", "Meals with friends"),
                ("Online Shopping", shop, "Shopping", "Expense", f"{ym}-18", "Debit / Credit Card", "Personal items"),
                ("Monthly SIP Savings", sav, "Savings & Investments", "Expense", f"{ym}-20", "Net Banking", "Automated savings"),
            ]
            for title, amt, cat, ttype, dt, pm, note in rows:
                conn.execute(
                    """
                    INSERT INTO transactions
                    (user_id, title, amount, category, transaction_type, "date", note, payment_method)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, title, amt, cat, ttype, dt, note, pm),
                )

        # Add sample budgets for the current month if none exist yet
        sample_budgets = [
            ("__OVERALL__", 27000),
            ("Housing & Rent", 8500),
            ("Groceries", 4500),
            ("Food & Dining", 3000),
            ("Shopping", 2500),
            ("Transportation", 2000),
        ]
        for cat, lim in sample_budgets:
            conn.execute(
                """
                INSERT INTO budgets (user_id, month, category, limit_amount)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(user_id, month, category) DO NOTHING
                """,
                (user_id, current_month, cat, lim),
            )

        # Add sample recurring bills if user has none
        bill_count = conn.execute(
            "SELECT COUNT(*) FROM recurring_bills WHERE user_id = ?", (user_id,)
        ).fetchone()[0]
        if bill_count == 0:
            conn.execute(
                """
                INSERT INTO recurring_bills (user_id, title, amount, category, due_day)
                VALUES (?, 'Broadband Wi-Fi', 799, 'Utilities & Bills', 5),
                       (?, 'OTT Streaming Bundle', 499, 'Subscriptions', 28)
                """,
                (user_id, user_id),
            )

        conn.commit()
    finally:
        conn.close()

    flash("Loaded 6 months of sample transactions, budgets, and bill reminders!", "success")
    return redirect(url_for("dashboard"))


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

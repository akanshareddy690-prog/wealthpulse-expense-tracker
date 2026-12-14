import os
import sqlite3

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.environ.get("DATABASE_PATH", "").strip() or os.path.join(
    BASE_DIR, "expenses.db"
)


def get_connection():
    """Return a SQLite connection with row dictionary access and foreign keys enabled."""
    db_dir = os.path.dirname(os.path.abspath(DATABASE))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def _ensure_column(connection, table_name, column_name, column_def):
    """Safely add a column to an existing SQLite table without losing data."""
    columns = [
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table_name})").fetchall()
    ]
    if column_name not in columns:
        connection.execute(
            f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_def}"
        )


def init_db():
    """Create or migrate all application tables."""
    connection = get_connection()
    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                currency TEXT NOT NULL DEFAULT '₹',
                monthly_savings_goal REAL NOT NULL DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        _ensure_column(connection, "users", "currency", "TEXT NOT NULL DEFAULT '₹'")
        _ensure_column(
            connection,
            "users",
            "monthly_savings_goal",
            "REAL NOT NULL DEFAULT 0",
        )
        _ensure_column(connection, "users", "username", "TEXT")
        _ensure_column(connection, "users", "phone", "TEXT")
        _ensure_column(connection, "users", "google_sub", "TEXT")
        _ensure_column(connection, "users", "security_question", "TEXT")
        _ensure_column(connection, "users", "security_answer_hash", "TEXT")
        _ensure_column(connection, "users", "recovery_code_hash", "TEXT")
        _ensure_column(connection, "users", "reset_code_hash", "TEXT")
        _ensure_column(connection, "users", "reset_code_expires", "TEXT")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES users(id),
                title TEXT NOT NULL,
                amount REAL NOT NULL,
                category TEXT NOT NULL,
                transaction_type TEXT NOT NULL,
                date TEXT NOT NULL,
                note TEXT,
                payment_method TEXT DEFAULT 'UPI / Card',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        _ensure_column(
            connection,
            "transactions",
            "user_id",
            "INTEGER REFERENCES users(id)",
        )
        _ensure_column(
            connection,
            "transactions",
            "payment_method",
            "TEXT DEFAULT 'UPI / Card'",
        )
        _ensure_column(
            connection,
            "transactions",
            "created_at",
            "TEXT DEFAULT CURRENT_TIMESTAMP",
        )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS budgets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id),
                month TEXT NOT NULL,
                category TEXT NOT NULL,
                limit_amount REAL NOT NULL,
                UNIQUE(user_id, month, category)
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS recurring_bills (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id),
                title TEXT NOT NULL,
                amount REAL NOT NULL,
                category TEXT NOT NULL,
                due_day INTEGER NOT NULL,
                last_paid_month TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_transactions_user_date
            ON transactions(user_id, date)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_budgets_user_month
            ON budgets(user_id, month)
        """)
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_bills_user_active
            ON recurring_bills(user_id, is_active)
        """)
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_unique
            ON users(username) WHERE username IS NOT NULL AND username != ''
        """)
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_phone_unique
            ON users(phone) WHERE phone IS NOT NULL AND phone != ''
        """)
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub_unique
            ON users(google_sub) WHERE google_sub IS NOT NULL AND google_sub != ''
        """)
        connection.commit()
    finally:
        connection.close()


if __name__ == "__main__":
    init_db()
    print("Database created/upgraded successfully at:", DATABASE)

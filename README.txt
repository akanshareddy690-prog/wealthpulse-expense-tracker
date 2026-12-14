WEALTHPULSE - PERSONAL EXPENSE TRACKING & MONTHLY BUDGETS (MULTI-USER)

Files included:
- app.py                      : Flask routes, authentication (Email/Phone/Username + Google OAuth), Forgot Password, CSV import/export, offline sync API
- database.py                 : SQLite schema & safe migrations (users, transactions, budgets, recurring_bills)
- analytics.py                : Next-month spending forecast, auto-categorization, 50/30/20 spending plan
- requirements.txt            : Python dependencies (flask, gunicorn)
- static/css/style.css        : Responsive Midnight Indigo & Emerald stylesheet
- static/js/app.js            : Smart category suggester & browser offline draft queue sync
- static/js/chart.umd.min.js  : Local Chart.js bundle (works offline)
- templates/                  : landing.html, login.html, register.html, forgot_password.html, home.html, index.html, edit.html, budgets.html, insights.html, account.html
- tests/test_app.py           : Automated end-to-end test suite

How to run locally:
1. Install dependencies (one-time):
   pip install -r requirements.txt

2. Start the app from this folder:
   python app.py

3. Open in your browser:
   http://127.0.0.1:5000

4. Run the test suite:
   python -m unittest discover -s tests -v

Optional environment variables for production hosting:
- SECRET_KEY              : Strong random Flask session secret
- DATABASE_PATH           : Path to persistent SQLite DB file (e.g., /data/expenses.db)
- SESSION_COOKIE_SECURE   : Set to "1" when serving over HTTPS
- GOOGLE_CLIENT_ID        : Google OAuth 2.0 Client ID (for Continue with Google)
- GOOGLE_CLIENT_SECRET    : Google OAuth 2.0 Client Secret
- SMTP_HOST / SMTP_PORT   : SMTP server for Forgot Password email verification codes
- SMTP_USER / SMTP_PASSWORD / SMTP_FROM

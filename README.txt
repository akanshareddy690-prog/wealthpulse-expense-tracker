WEALTHPULSE - REAL-TIME PERSONAL EXPENSE ANALYSIS & BUDGET PREDICTION (MULTI-USER)

Files included:
- app.py                  : Flask routes, authentication, CSRF protection, CSV import/export, offline sync API
- database.py             : SQLite schema & safe migrations (users, transactions, budgets, recurring_bills)
- analytics.py            : Multi-model prediction (Weighted, Linear Trend, Average), auto-categorization, 50/30/20 Money Health Score
- requirements.txt        : Python dependencies (flask)
- static/css/style.css    : Money-themed responsive UI stylesheet
- static/js/app.js        : Smart category suggester & browser offline draft queue sync
- templates/              : base.html, login.html, register.html, home.html, index.html, edit.html, budgets.html, insights.html

How to run (Beginner Guide):
1. Install Flask (one-time):
   pip install -r requirements.txt

2. Run the app from this folder:
   python app.py

3. Open in your browser:
   http://127.0.0.1:5000

4. First time setup:
   - Click "Create a free account" to register User 1.
   - Click "Load 6-Month Sample Data" on the Home page to test charts, budgets, and predictions right away.
   - Register a second user in a private/incognito window to verify strict multi-user isolation!

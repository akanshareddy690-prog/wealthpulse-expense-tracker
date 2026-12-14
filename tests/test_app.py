import io
import os
import re
import sys
import tempfile
import unittest

PROJECT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

import database  # noqa: E402
import app as wp  # noqa: E402


def extract_csrf(html_text):
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    if not match:
        raise AssertionError("CSRF token not found in HTML response")
    return match.group(1)


class WealthPulseTestCase(unittest.TestCase):
    def setUp(self):
        fd, self.tmp_db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self._orig_db = database.DATABASE
        database.DATABASE = self.tmp_db
        database.init_db()
        wp._RATE_LIMIT_ATTEMPTS.clear()
        wp.app.config["TESTING"] = True
        self.client = wp.app.test_client()

    def tearDown(self):
        database.DATABASE = self._orig_db
        if os.path.exists(self.tmp_db):
            os.remove(self.tmp_db)

    def register_user(
        self,
        name="Test User",
        email="test@example.com",
        username="testuser",
        phone="+919876543210",
        password="password123",
    ):
        r = self.client.get("/register")
        self.assertEqual(r.status_code, 200)
        csrf = extract_csrf(r.get_data(as_text=True))
        res = self.client.post(
            "/register",
            data={
                "csrf_token": csrf,
                "name": name,
                "email": email,
                "username": username,
                "phone": phone,
                "currency": "₹",
                "password": password,
                "confirm_password": password,
                "security_question": "What city were you born in?",
                "security_answer": "Hyderabad",
            },
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        html = res.get_data(as_text=True)
        self.assertIn("Account created!", html)
        match = re.search(r"(WP-[A-F0-9]{4}-[A-F0-9]{4})", html)
        self.assertIsNotNone(match)
        return match.group(1)

    def login_user(self, identifier="test@example.com", password="password123"):
        r = self.client.get("/login")
        csrf = extract_csrf(r.get_data(as_text=True))
        return self.client.post(
            "/login",
            data={"csrf_token": csrf, "identifier": identifier, "password": password},
            follow_redirects=True,
        )

    def test_landing_page_and_session_security(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Simple Expense Tracking", r.data)
        self.assertTrue(wp.app.config["SESSION_COOKIE_HTTPONLY"])
        self.assertEqual(wp.app.config["SESSION_COOKIE_SAMESITE"], "Lax")

    def test_multi_login_and_password_recovery(self):
        recovery_code = self.register_user()

        # Login with username, phone, and email
        for ident in ("testuser", "+919876543210", "test@example.com"):
            r = self.login_user(identifier=ident)
            self.assertEqual(r.status_code, 200)
            self.assertIn(b"Welcome, Test User!", r.data)
            self.client.get("/logout", follow_redirects=True)

        # Reset via security answer
        r = self.client.get("/forgot-password")
        csrf = extract_csrf(r.get_data(as_text=True))
        r = self.client.post(
            "/forgot-password",
            data={"csrf_token": csrf, "action": "lookup", "identifier": "testuser"},
        )
        self.assertIn(b"What city were you born in?", r.data)
        csrf = extract_csrf(r.get_data(as_text=True))
        r = self.client.post(
            "/forgot-password",
            data={
                "csrf_token": csrf,
                "action": "reset",
                "identifier": "testuser",
                "security_answer": "hyderabad",
                "new_password": "newpassword123",
                "confirm_password": "newpassword123",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Password updated successfully!", r.data)

        # Reset via backup recovery code
        r = self.client.get("/forgot-password")
        csrf = extract_csrf(r.get_data(as_text=True))
        r = self.client.post(
            "/forgot-password",
            data={"csrf_token": csrf, "action": "lookup", "identifier": "+919876543210"},
        )
        csrf = extract_csrf(r.get_data(as_text=True))
        r = self.client.post(
            "/forgot-password",
            data={
                "csrf_token": csrf,
                "action": "reset",
                "identifier": "+919876543210",
                "recovery_code": recovery_code,
                "new_password": "password123",
                "confirm_password": "password123",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Your new backup recovery code is:", r.data)

        # Reset via mocked email verification code
        sent = []
        orig_smtp = wp._smtp_configured
        orig_send = wp._send_reset_email
        wp._smtp_configured = lambda: True
        wp._send_reset_email = lambda to_email, name, code: sent.append((to_email, code))
        try:
            r = self.client.get("/forgot-password")
            csrf = extract_csrf(r.get_data(as_text=True))
            r = self.client.post(
                "/forgot-password",
                data={
                    "csrf_token": csrf,
                    "action": "send_email_code",
                    "identifier": "test@example.com",
                },
            )
            self.assertEqual(len(sent), 1)
            csrf = extract_csrf(r.get_data(as_text=True))
            r = self.client.post(
                "/forgot-password",
                data={
                    "csrf_token": csrf,
                    "action": "reset",
                    "identifier": "test@example.com",
                    "email_code": sent[0][1],
                    "new_password": "finalpassword123",
                    "confirm_password": "finalpassword123",
                },
                follow_redirects=True,
            )
            self.assertIn(b"Password updated successfully!", r.data)
        finally:
            wp._smtp_configured = orig_smtp
            wp._send_reset_email = orig_send

    def test_login_rate_limiting_and_google_fallback(self):
        r = self.client.get("/auth/google", follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Google Sign-In needs GOOGLE_CLIENT_ID", r.data)

        self.register_user()
        for _ in range(10):
            res = self.login_user(password="wrongpass")
            self.assertEqual(res.status_code, 200)

        blocked = self.login_user(password="wrongpass")
        self.assertEqual(blocked.status_code, 429)
        self.assertIn(b"Too many failed login attempts", blocked.data)

    def test_transactions_budgets_bills_csv_insights_and_account_delete(self):
        self.register_user()
        self.login_user()

        # Verify /account loads and updates profile
        r = self.client.get("/account")
        self.assertEqual(r.status_code, 200)
        csrf = extract_csrf(r.get_data(as_text=True))
        r = self.client.post(
            "/account/security",
            data={
                "csrf_token": csrf,
                "action": "save_security",
                "name": "Updated User",
                "currency": "$",
                "monthly_savings_goal": "500",
                "username": "testuser",
                "phone": "+919876543210",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Account settings saved!", r.data)

        # Dashboard CRUD + filters + local Chart.js reference
        r = self.client.get("/dashboard")
        self.assertIn(b"chart.umd.min.js", r.data)
        csrf = extract_csrf(r.get_data(as_text=True))

        self.client.post(
            "/add",
            data={
                "csrf_token": csrf,
                "title": "Salary",
                "transaction_type": "Income",
                "amount": "5000",
                "category": "Salary",
                "date": "2026-12-01",
                "payment_method": "Net Banking",
                "note": "Monthly pay",
            },
            follow_redirects=True,
        )
        r = self.client.post(
            "/add",
            data={
                "csrf_token": csrf,
                "title": "Swiggy Lunch",
                "transaction_type": "Expense",
                "amount": "250",
                "category": "Food & Dining",
                "date": "2026-12-05",
                "payment_method": "UPI",
                "note": "Lunch",
            },
            follow_redirects=True,
        )
        self.assertIn(b"$5,000.00", r.data)
        self.assertIn(b"Swiggy Lunch", r.data)

        # Verify Type, Category, and Search filters + Reset + Edit + Delete
        r = self.client.get("/dashboard?month=2026-12&type=Income")
        self.assertIn(b'data-tx-title="Salary"', r.data)
        self.assertNotIn(b'data-tx-title="Swiggy Lunch"', r.data)
        self.assertIn(b"Reset", r.data)

        r = self.client.get("/dashboard?month=2026-12&category=Food+%26+Dining")
        self.assertIn(b'data-tx-title="Swiggy Lunch"', r.data)
        self.assertNotIn(b'data-tx-title="Salary"', r.data)

        r = self.client.get("/dashboard?month=2026-12&q=nonexistent_term")
        self.assertIn(b"No matching transactions found.", r.data)
        self.assertIn(b"Reset filters", r.data)

        r = self.client.get("/edit/2")
        self.assertEqual(r.status_code, 200)
        csrf_edit = extract_csrf(r.get_data(as_text=True))
        r = self.client.post(
            "/edit/2",
            data={
                "csrf_token": csrf_edit,
                "title": "Joe's Cafe Dinner",
                "transaction_type": "Expense",
                "amount": "300",
                "category": "Food & Dining",
                "date": "2026-12-05",
                "payment_method": "UPI",
                "note": "Updated note",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Transaction updated successfully!", r.data)
        self.assertIn(b"Joe&#39;s Cafe Dinner", r.data)

        r = self.client.post(
            "/delete/2",
            data={"csrf_token": csrf_edit},
            follow_redirects=True,
        )
        self.assertIn(b"Transaction deleted.", r.data)
        self.assertNotIn(b"Joe&#39;s Cafe Dinner", r.data)

        # Budgets, bills, CSV, insights, APIs
        r = self.client.get("/budgets?month=2026-12")
        csrf = extract_csrf(r.get_data(as_text=True))
        r = self.client.post(
            "/budgets/save",
            data={
                "csrf_token": csrf,
                "month": "2026-12",
                "category": "__OVERALL__",
                "limit_amount": "2000",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Remove overall monthly budget?", r.data)

        r = self.client.post(
            "/bills/add",
            data={
                "csrf_token": csrf,
                "month": "2026-12",
                "title": "Wi-Fi",
                "amount": "60",
                "category": "Utilities & Bills",
                "due_day": "10",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Wi-Fi", r.data)

        r = self.client.post(
            "/bills/pay/1",
            data={"csrf_token": csrf, "month": "2026-12"},
            follow_redirects=True,
        )
        self.assertIn(b"Logged", r.data)

        csv_bytes = io.BytesIO(
            b"date,title,amount,category,transaction_type,payment_method,note\n,Metro Ride,50,,Expense,UPI,\n"
        )
        r = self.client.post(
            "/import-csv",
            data={"csrf_token": csrf, "csv_file": (csv_bytes, "import.csv")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"1 transactions imported, 0 rows skipped", r.data)

        r = self.client.get("/insights?month=2026-12")
        self.assertIn(b"Monthly Spending Plan (50/30/20)", r.data)

        r = self.client.get("/api/suggest-category?title=Uber%20Ride&type=Expense")
        self.assertEqual(r.get_json()["category"], "Transportation")

        r = self.client.post(
            "/api/sync-offline",
            json={
                "transactions": [
                    {
                        "title": "Tea",
                        "amount": "20",
                        "category": "Food & Dining",
                        "transaction_type": "Expense",
                        "date": "2026-12-10",
                    }
                ]
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(r.get_json()["synced"], 1)

        # Multi-user isolation check: second user cannot access first user's transaction #1
        self.client.get("/logout", follow_redirects=True)
        self.register_user(
            name="Other User",
            email="other@example.com",
            username="otheruser",
            phone="+919999999999",
        )
        self.login_user(identifier="other@example.com")
        r = self.client.get("/edit/1", follow_redirects=True)
        self.assertIn(b"Transaction not found.", r.data)

        # Delete second user's account
        r = self.client.get("/account")
        csrf = extract_csrf(r.get_data(as_text=True))
        r = self.client.post(
            "/account/delete",
            data={
                "csrf_token": csrf,
                "confirm_delete": "DELETE",
                "password": "password123",
            },
            follow_redirects=True,
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"permanently deleted", r.data)


if __name__ == "__main__":
    unittest.main()

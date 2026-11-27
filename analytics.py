"""
Transparent analytics, multi-model budget forecasting, auto-categorization,
and 50/30/20 financial literacy helpers.

Designed to directly address Literature Survey gaps:
- Chitrabhanu et al. (2026): Weighted Prediction, Linear Trend, and Average Prediction
- Grobler-Debska et al. (2025): Personal-scale time-series & BI metrics
- Saini et al. (2025): Explainable prediction logic with explicit confidence & limitations
- Mishra et al. (2024): Integrated 50/30/20 financial literacy & actionable money guidance
"""

NEEDS_CATEGORIES = [
    "Housing & Rent",
    "Groceries",
    "Utilities & Bills",
    "Transportation",
    "Healthcare",
    "Education",
]

WANTS_CATEGORIES = [
    "Food & Dining",
    "Shopping",
    "Entertainment",
    "Subscriptions",
    "Travel",
    "Personal Care",
]

SAVINGS_CATEGORIES = [
    "Savings & Investments",
]

OTHER_EXPENSE_CATEGORIES = [
    "Other",
]

EXPENSE_CATEGORIES = (
    NEEDS_CATEGORIES
    + WANTS_CATEGORIES
    + SAVINGS_CATEGORIES
    + OTHER_EXPENSE_CATEGORIES
)

INCOME_CATEGORIES = [
    "Salary",
    "Freelance",
    "Allowance / Pocket Money",
    "Scholarship / Stipend",
    "Investments",
    "Gift / Bonus",
    "Other Income",
]

PAYMENT_METHODS = [
    "UPI",
    "Debit / Credit Card",
    "Cash",
    "Net Banking",
    "Wallet",
]

KEYWORD_CATEGORY_MAP = {
    "Income": {
        "Salary": ["salary", "payroll", "stipend", "paycheck", "wages"],
        "Freelance": ["freelance", "client", "project", "consulting", "gig"],
        "Allowance / Pocket Money": ["allowance", "pocket", "parents", "family"],
        "Scholarship / Stipend": ["scholarship", "grant", "fellowship"],
        "Investments": ["dividend", "interest", "returns", "profit", "mutual fund"],
        "Gift / Bonus": ["bonus", "gift", "reward", "cashback", "prize"],
    },
    "Expense": {
        "Housing & Rent": ["rent", "hostel", "pg", "deposit", "maintenance", "flat"],
        "Groceries": ["grocery", "groceries", "bigbasket", "blinkit", "zepto", "milk", "vegetables", "supermarket", "dmart"],
        "Utilities & Bills": ["electricity", "water", "wifi", "broadband", "recharge", "mobile", "gas", "bill", "emi"],
        "Transportation": ["uber", "ola", "rapido", "metro", "bus", "train", "petrol", "diesel", "fuel", "auto", "cab", "flight"],
        "Healthcare": ["pharmacy", "medicine", "doctor", "hospital", "clinic", "dental", "health"],
        "Education": ["tuition", "books", "course", "udemy", "exam", "college", "stationery", "fees"],
        "Food & Dining": ["swiggy", "zomato", "restaurant", "cafe", "coffee", "tea", "lunch", "dinner", "breakfast", "pizza", "burger", "snacks"],
        "Shopping": ["amazon", "flipkart", "myntra", "clothes", "shoes", "mall", "electronics", "shopping"],
        "Entertainment": ["movie", "cinema", "bookmyshow", "game", "concert", "outing", "party"],
        "Subscriptions": ["netflix", "spotify", "prime", "youtube", "icloud", "subscription", "gym"],
        "Travel": ["hotel", "trip", "vacation", "airbnb", "resort", "tour"],
        "Personal Care": ["salon", "haircut", "skincare", "cosmetics", "laundry"],
        "Savings & Investments": ["sip", "mutual fund", "rd", "fd", "ppf", "gold", "stocks", "savings"],
    },
}


def suggest_category(title, transaction_type="Expense"):
    """Suggest the best matching category from the transaction title using transparent keyword rules."""
    cleaned = (title or "").strip().lower()
    if not cleaned:
        return {"category": None, "matched_keyword": None, "reason": ""}

    rules = KEYWORD_CATEGORY_MAP.get(transaction_type, KEYWORD_CATEGORY_MAP["Expense"])
    for category, keywords in rules.items():
        for kw in keywords:
            if kw in cleaned:
                return {
                    "category": category,
                    "matched_keyword": kw,
                    "reason": f"Matched keyword '{kw}'",
                }

    default_cat = "Other Income" if transaction_type == "Income" else "Other"
    return {
        "category": default_cat,
        "matched_keyword": None,
        "reason": "No specific keyword matched; defaulted to Other.",
    }


def predict_next_month_budget(monthly_series):
    """
    Compute multi-model budget predictions from chronological (month, expense_total) pairs.

    Returns simple average, weighted moving average, linear regression trend,
    a recommended blended forecast, trend direction, confidence, and limitations.
    """
    values = [float(total) for _, total in monthly_series if total is not None]
    months_count = len(values)

    if months_count == 0:
        return {
            "recommended": 0.0,
            "simple_average": 0.0,
            "weighted_average": 0.0,
            "linear_trend": 0.0,
            "trend_direction": "flat",
            "trend_delta": 0.0,
            "confidence": "None",
            "months_analyzed": 0,
            "explanation": "Add your first expense transactions to unlock budget predictions.",
            "limitation": "No historical expense data exists yet for this account.",
        }

    # 1. Simple Moving Average (up to last 3 months)
    recent_3 = values[-3:]
    simple_avg = sum(recent_3) / len(recent_3)

    # 2. Weighted Moving Average (higher weight on recent months)
    if len(recent_3) == 1:
        weighted_avg = recent_3[0]
    elif len(recent_3) == 2:
        weighted_avg = 0.65 * recent_3[1] + 0.35 * recent_3[0]
    else:
        weighted_avg = 0.50 * recent_3[2] + 0.30 * recent_3[1] + 0.20 * recent_3[0]

    # 3. Linear Regression Trend across all available months (x = 0..n-1)
    if months_count == 1:
        linear_pred = values[0]
        slope = 0.0
    else:
        n = months_count
        x_mean = (n - 1) / 2.0
        y_mean = sum(values) / n
        numerator = sum((i - x_mean) * (y - y_mean) for i, y in enumerate(values))
        denominator = sum((i - x_mean) ** 2 for i in range(n))
        slope = numerator / denominator if denominator > 0 else 0.0
        intercept = y_mean - slope * x_mean
        linear_pred = max(0.0, intercept + slope * n)

    if months_count >= 3:
        recommended = 0.55 * weighted_avg + 0.45 * linear_pred
    else:
        recommended = weighted_avg

    if slope > 100:
        trend_direction = "up"
    elif slope < -100:
        trend_direction = "down"
    else:
        trend_direction = "flat"

    if months_count < 2:
        confidence = "Low"
        explanation = (
            "Only 1 month of expense data is available, so all three models use that month as a baseline."
        )
        limitation = (
            "Single-month forecasts cannot detect spending trends or seasonal spikes yet."
        )
    elif months_count <= 3:
        confidence = "Medium"
        explanation = (
            f"Combines your last {months_count} months with extra weight on your most recent spending."
        )
        limitation = (
            "Short history (2-3 months) reacts strongly to one-off large bills or purchases."
        )
    else:
        confidence = "High"
        explanation = (
            f"Blends Weighted Moving Average (55%) and Linear Trend Regression (45%) across {months_count} months."
        )
        limitation = (
            "Linear regression assumes gradual changes and may underestimate sudden annual expenses or festivals."
        )

    return {
        "recommended": round(recommended, 2),
        "simple_average": round(simple_avg, 2),
        "weighted_average": round(weighted_avg, 2),
        "linear_trend": round(linear_pred, 2),
        "trend_direction": trend_direction,
        "trend_delta": round(slope, 2),
        "confidence": confidence,
        "months_analyzed": months_count,
        "explanation": explanation,
        "limitation": limitation,
    }


def predict_category_budgets(category_month_rows):
    """
    Given rows of (category, month, total) ordered by category, month ASC,
    return weighted predictions per category for next month.
    """
    grouped = {}
    for row in category_month_rows:
        cat = row["category"]
        grouped.setdefault(cat, []).append(float(row["total"] or 0))

    suggestions = []
    for cat, vals in grouped.items():
        recent = vals[-3:]
        if len(recent) == 1:
            pred = recent[0]
        elif len(recent) == 2:
            pred = 0.65 * recent[1] + 0.35 * recent[0]
        else:
            pred = 0.50 * recent[2] + 0.30 * recent[1] + 0.20 * recent[0]
        suggestions.append({
            "category": cat,
            "predicted_amount": round(pred, 2),
            "last_amount": round(vals[-1], 2),
            "months": len(vals),
        })

    suggestions.sort(key=lambda item: item["predicted_amount"], reverse=True)
    return suggestions


def classify_bucket(category):
    """Classify an expense category into Needs, Wants, or Savings for 50/30/20 analysis."""
    if category in NEEDS_CATEGORIES:
        return "Needs"
    if category in SAVINGS_CATEGORIES:
        return "Savings"
    return "Wants"


def analyze_financial_health(
    total_income,
    total_expenses,
    category_totals,
    overall_budget=0.0,
    currency="₹",
):
    """
    Compute 50/30/20 breakdown, Money Health Score (0-100), and plain-English
    financial literacy tips tailored to the user's current month.
    """
    needs_total = 0.0
    wants_total = 0.0
    savings_tx_total = 0.0

    for cat, amt in category_totals.items():
        bucket = classify_bucket(cat)
        if bucket == "Needs":
            needs_total += amt
        elif bucket == "Savings":
            savings_tx_total += amt
        else:
            wants_total += amt

    non_savings_expenses = needs_total + wants_total
    net_balance = max(0.0, total_income - total_expenses)
    effective_savings = net_balance + savings_tx_total

    base = total_income if total_income > 0 else (non_savings_expenses + savings_tx_total)
    if base > 0:
        needs_pct = round((needs_total / base) * 100, 1)
        wants_pct = round((wants_total / base) * 100, 1)
        savings_pct = round((effective_savings / base) * 100, 1)
    else:
        needs_pct = wants_pct = savings_pct = 0.0

    # Calculate Money Health Score (0-100)
    score = 50
    tips = []

    if total_income == 0 and total_expenses == 0:
        return {
            "score": 0,
            "grade": "Get Started",
            "needs_total": 0.0,
            "wants_total": 0.0,
            "savings_total": 0.0,
            "needs_pct": 0.0,
            "wants_pct": 0.0,
            "savings_pct": 0.0,
            "tips": [
                "Add your monthly income (salary, allowance, or stipend) and daily expenses to unlock your 50/30/20 Money Health Score.",
                "Tip: The 50/30/20 rule suggests spending ~50% on Needs, ~30% on Wants, and saving at least 20%.",
            ],
        }

    # Savings score contribution (up to +30 / -20)
    if total_income > 0:
        if savings_pct >= 20:
            score += 30
            tips.append(
                f"Great job! You are saving {savings_pct}% of your income, meeting the 20% 50/30/20 benchmark."
            )
        elif savings_pct >= 10:
            score += 15
            tips.append(
                f"You saved {savings_pct}% this month. Try shifting just {round(20 - savings_pct, 1)}% from Wants to reach the 20% target."
            )
        elif total_expenses > total_income:
            score -= 20
            deficit = total_expenses - total_income
            tips.append(
                f"Alert: Your expenses exceed income by {currency}{deficit:,.2f}. Review non-essential Wants first."
            )
        else:
            score += 5
            tips.append(
                f"Your savings rate is {savings_pct}%. Setting aside even a small fixed amount right after receiving income builds consistency."
            )
    else:
        tips.append(
            "You haven't recorded any Income for this month yet—add your income source so your savings rate is accurate."
        )

    # Wants discipline (up to +10 / -10)
    if base > 0:
        if wants_pct <= 30:
            score += 10
        elif wants_pct > 40:
            score -= 10
            tips.append(
                f"Wants make up {wants_pct}% of your flow (target is <= 30%). Watch Food & Dining, Shopping, or Subscriptions."
            )

    # Budget adherence (up to +10 / -15)
    if overall_budget > 0:
        usage_pct = (non_savings_expenses / overall_budget) * 100
        if usage_pct <= 85:
            score += 10
            tips.append(
                f"You've used {usage_pct:.0f}% of your {currency}{overall_budget:,.0f} monthly budget—well within safe limits."
            )
        elif usage_pct <= 100:
            score += 4
            tips.append(
                f"Caution: You've used {usage_pct:.0f}% of your monthly budget. Slow down discretionary spending for the rest of the month."
            )
        else:
            score -= 15
            over_amt = non_savings_expenses - overall_budget
            tips.append(
                f"Over Budget: Spending is {currency}{over_amt:,.2f} above your {currency}{overall_budget:,.0f} monthly budget."
            )
    else:
        tips.append(
            "Set a monthly budget limit in the Budgets & Bills tab to get real-time overspending alerts."
        )

    score = max(10, min(100, int(round(score))))
    if score >= 80:
        grade = "Excellent"
    elif score >= 65:
        grade = "Good"
    elif score >= 45:
        grade = "Fair"
    else:
        grade = "Needs Attention"

    return {
        "score": score,
        "grade": grade,
        "needs_total": round(needs_total, 2),
        "wants_total": round(wants_total, 2),
        "savings_total": round(effective_savings, 2),
        "needs_pct": needs_pct,
        "wants_pct": wants_pct,
        "savings_pct": savings_pct,
        "tips": tips,
    }

# Banking Transaction Intelligence — Detection, Risk Classification & Dashboard

**Workstream:** Person 3 (`person_3_analytics/`)  
**Scope:** Anomaly Detection Rules (R02 & R04), Multi-Workstream Alert Consolidation, Risk Precedence Classification, and Interactive Power BI Dashboard.

---

## Repository Structure

```text
├── person_3_analytics/
│   ├── detect_anomalies.py          # Python implementation for R02, R04, alert consolidation & risk summary
│   ├── location_coordinates.csv     # Documented city coordinate lookup table for R04 Haversine distance
│   └── powerbi_dax_measures.dax     # Complete DAX formulas and modeling logic for Power BI
├── output/                          # Generated CSV artifacts (created on execution)
│   ├── suspicious_person3.csv       # Rule R02 & R04 alerts
│   ├── suspicious_report.csv        # Consolidated alert report across all detection rules
│   └── account_risk_summary.csv     # Account-level risk rollup (High > Medium > Low)
├── dashboard/                       # Power BI (.pbix) and dashboard validation screenshots
├── requirements.txt                 # Python dependencies
├── .gitignore                       # Git ignore rules
└── README.md                        # Technical documentation, thresholds, and validation checklist
```

---

## What Was Implemented

### 1. Detection Rule R02 — Rapid Transaction Burst
* **Logic:** Groups transactions by `account_id`, sorts chronologically by `transaction_timestamp`, and flags consecutive transactions occurring within **`<= 10 minutes`**.
* **Deduplication Convention:** Flags the **later transaction** in each qualifying pair to prevent inflated duplicate alert rows.
* **Risk Level:** `Medium`

### 2. Detection Rule R04 — Geographic Anomaly (Distant Locations)
* **Logic:** Compares consecutive transactions per account occurring within **`<= 30 minutes`** and calculates great-circle distance using the **Haversine formula** against `location_coordinates.csv`. Flags pairs exceeding **`> 100 km`**.
* **Data Integrity Rule:** Never infers distance from arbitrary text strings. Pairs with unmapped locations are logged as **not evaluated** rather than fabricating synthetic coordinates.
* **Risk Level:** `High`

### 3. Alert Consolidation & Risk Precedence
* Enforces the canonical 6-column alert schema (`transaction_id`, `account_id`, `transaction_amount`, `detection_rule`, `risk_category`, `reason`).
* Preserves **one row per triggered rule** (never drops a second rule when a transaction triggers multiple rules).
* Applies documented severity precedence (`High` > `Medium` > `Low`) when summarizing account-level risk.
* All alert reasons use neutral compliance phrasing (`requires investigation`) rather than claiming confirmed fraud.

### 4. Interactive Power BI Dashboard
* **Data Model:** Connects `cleaned_transactions.csv` and `suspicious_report.csv` via `transaction_id` and `account_id` (avoiding unconfigured many-to-many joins), with typed fields (`Date/Time`, `Decimal Number`, `Text`).
* **KPI Cards:** Total Transactions, Total Debit, Total Credit, Failed Transactions, Suspicious Alerts, and Unique Flagged Transactions.
* **Visuals:** Daily/Monthly transaction trends, Risk Category distribution chart, Top 10 active accounts, Transaction Mode breakdown (`UPI`, `ATM`, `NEFT`, `IMPS`, `Card`), and Branch-wise activity.
* **Slicers:** Date, Branch, Transaction Mode, and Risk Category.

---

## How to Run

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run detection & consolidation pipeline
cd person_3_analytics
python detect_anomalies.py
```

> **Note on Thresholds:** All numeric thresholds (`10 minutes`, `30 minutes`, `100 km`) are configurable MVP demonstration parameters and do not represent official banking policy.

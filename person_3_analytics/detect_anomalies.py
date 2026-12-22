import os
from math import radians, sin, cos, sqrt, atan2
import pandas as pd

# ==============================================================================
# PERSON 3: DETECTION RULES (R02 & R04), ALERT CONSOLIDATION & RISK SUMMARY
# ==============================================================================
CLEANED_TRANSACTIONS_PATH = "../output/cleaned_transactions.csv"
PERSON1_ALERTS_PATH = "../output/suspicious_person1.csv"
PERSON2_ALERTS_PATH = "../output/suspicious_person2.csv"
PERSON3_ALERTS_PATH = "../output/suspicious_person3.csv"
CONSOLIDATED_REPORT_PATH = "../output/suspicious_report.csv"
ACCOUNT_RISK_SUMMARY_PATH = "../output/account_risk_summary.csv"

# Documented MVP Demonstration Thresholds (Configurable; not official bank policy)
R02_TIME_THRESHOLD_MINUTES = 10
R04_TIME_THRESHOLD_MINUTES = 30
R04_DISTANCE_THRESHOLD_KM = 100.0

ALERT_COLUMNS = [
    "transaction_id",
    "account_id",
    "transaction_amount",
    "detection_rule",
    "risk_category",
    "reason",
]

# Documented city-to-city coordinate lookup table (latitude, longitude)
LOCATION_COORDS = {
    "Bengaluru": (12.9716, 77.5946),
    "Mysuru": (12.2958, 76.6394),
    "Mumbai": (19.0760, 72.8777),
    "Delhi": (28.7041, 77.1025),
    "Chennai": (13.0827, 80.2707),
    "Hyderabad": (17.3850, 78.4867),
    "Kolkata": (22.5726, 88.3639),
    "Pune": (18.5204, 73.8567),
    "Ahmedabad": (23.0225, 72.5714),
    "Jaipur": (26.9124, 75.7873),
    "Kochi": (9.9312, 76.2673),
    "Coimbatore": (11.0168, 76.9558),
    "Mangaluru": (12.9141, 74.8560),
    "Hubballi": (15.3647, 75.1240),
}


def haversine_km(coord1: tuple[float, float], coord2: tuple[float, float]) -> float:
    """Calculate great-circle distance in kilometers between two (lat, lon) pairs."""
    lat1, lon1 = map(radians, coord1)
    lat2, lon2 = map(radians, coord2)

    dlat = lat2 - lat1
    dlon = lon2 - lon1

    a = sin(dlat / 2) ** 2 + cos(lat1) * cos(lat2) * sin(dlon / 2) ** 2
    c = 2 * atan2(sqrt(a), sqrt(1 - a))
    return 6371.0 * c


def load_and_prepare_data(filepath: str) -> pd.DataFrame:
    """Load cleaned transactions, parse timestamps, and sort chronologically per account."""
    df = pd.read_csv(filepath)
    df["transaction_timestamp"] = pd.to_datetime(
        df["transaction_timestamp"], errors="coerce"
    )
    df = df.dropna(subset=["transaction_timestamp"])
    df = df.sort_values(["account_id", "transaction_timestamp"]).reset_index(drop=True)
    return df


def run_detections(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """
    Execute Person 3 detection rules:
      - R02: Multiple transactions within 10 minutes (flags later transaction in pair).
      - R04: Distant locations (> 100 km) within 30 minutes using Haversine formula.
    """
    alerts = []
    r04_not_evaluated_count = 0

    for _, group in df.groupby("account_id", sort=False):
        group = group.sort_values("transaction_timestamp")
        prev_row = None

        for _, row in group.iterrows():
            if prev_row is not None:
                time_gap = row["transaction_timestamp"] - prev_row["transaction_timestamp"]

                # Rule R02: Rapid transaction burst (<= 10 minutes)
                if time_gap <= pd.Timedelta(minutes=R02_TIME_THRESHOLD_MINUTES):
                    alerts.append(
                        {
                            "transaction_id": row["transaction_id"],
                            "account_id": row["account_id"],
                            "transaction_amount": row["transaction_amount"],
                            "detection_rule": "R02",
                            "risk_category": "Medium",
                            "reason": (
                                f"Multiple transactions within {R02_TIME_THRESHOLD_MINUTES} minutes "
                                "(requires investigation)"
                            ),
                        }
                    )

                # Rule R04: Distant locations (> 100 km) within 30 minutes
                if time_gap <= pd.Timedelta(minutes=R04_TIME_THRESHOLD_MINUTES):
                    loc1 = str(prev_row.get("transaction_location", "")).strip()
                    loc2 = str(row.get("transaction_location", "")).strip()

                    coord1 = LOCATION_COORDS.get(loc1)
                    coord2 = LOCATION_COORDS.get(loc2)

                    if coord1 is None or coord2 is None:
                        r04_not_evaluated_count += 1
                    else:
                        distance_km = haversine_km(coord1, coord2)
                        if distance_km > R04_DISTANCE_THRESHOLD_KM:
                            alerts.append(
                                {
                                    "transaction_id": row["transaction_id"],
                                    "account_id": row["account_id"],
                                    "transaction_amount": row["transaction_amount"],
                                    "detection_rule": "R04",
                                    "risk_category": "High",
                                    "reason": (
                                        f"Distant locations ({loc1} to {loc2}, {distance_km:.1f} km) "
                                        f"within {R04_TIME_THRESHOLD_MINUTES} minutes "
                                        "(requires investigation)"
                                    ),
                                }
                            )

            prev_row = row

    person3_df = pd.DataFrame(alerts, columns=ALERT_COLUMNS)
    return person3_df, r04_not_evaluated_count


def consolidate_alerts(person3_df: pd.DataFrame) -> pd.DataFrame:
    """
    Export suspicious_person3.csv and merge Person 1, Person 2, and Person 3 alerts
    into suspicious_report.csv while preserving one row per triggered rule.
    """
    os.makedirs(os.path.dirname(PERSON3_ALERTS_PATH), exist_ok=True)
    person3_df.to_csv(PERSON3_ALERTS_PATH, index=False)

    parts = []
    for path in [PERSON1_ALERTS_PATH, PERSON2_ALERTS_PATH, PERSON3_ALERTS_PATH]:
        if os.path.exists(path):
            part_df = pd.read_csv(path)
            if not part_df.empty:
                parts.append(part_df[ALERT_COLUMNS])

    all_alerts = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame(columns=ALERT_COLUMNS)
    all_alerts.to_csv(CONSOLIDATED_REPORT_PATH, index=False)
    return all_alerts


def generate_account_risk_summary(all_alerts: pd.DataFrame) -> pd.DataFrame:
    """
    Apply documented precedence (High > Medium > Low) at the account level
    for dashboard summary reporting without dropping rule-level rows.
    """
    if all_alerts.empty:
        summary = pd.DataFrame(
            columns=["account_id", "highest_risk_category", "alert_count", "unique_transactions"]
        )
    else:
        precedence = {"High": 3, "Medium": 2, "Low": 1}
        reverse_precedence = {3: "High", 2: "Medium", 1: "Low"}

        temp = all_alerts.copy()
        temp["risk_rank"] = temp["risk_category"].map(precedence).fillna(1)

        summary = (
            temp.groupby("account_id", as_index=False)
            .agg(
                max_rank=("risk_rank", "max"),
                alert_count=("transaction_id", "count"),
                unique_transactions=("transaction_id", "nunique"),
            )
        )
        summary["highest_risk_category"] = summary["max_rank"].map(reverse_precedence)
        summary = summary[["account_id", "highest_risk_category", "alert_count", "unique_transactions"]]

    summary.to_csv(ACCOUNT_RISK_SUMMARY_PATH, index=False)
    return summary


if __name__ == "__main__":
    transactions_df = load_and_prepare_data(CLEANED_TRANSACTIONS_PATH)
    p3_alerts, unevaluated_r04 = run_detections(transactions_df)
    consolidated_df = consolidate_alerts(p3_alerts)
    account_summary_df = generate_account_risk_summary(consolidated_df)

    print(f"Loaded clean transactions: {len(transactions_df)}")
    print(f"Person 3 alerts generated (R02/R04): {len(p3_alerts)}")
    print(f"R04 pairs marked not evaluated (missing coordinates): {unevaluated_r04}")
    print(f"Total consolidated alert rows: {len(consolidated_df)}")
    print(f"Unique flagged transactions: {consolidated_df['transaction_id'].nunique() if not consolidated_df.empty else 0}")
